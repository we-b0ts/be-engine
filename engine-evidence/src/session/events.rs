//! Bounded coordinator evidence. Apply cursors and visibility to the ordered
//! metadata stream before opening any selected HTTP or scheduler payload.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use traffic_model::{
    observation::{
        RequestObservation,
        scheduler::{Action, Outcome, SchedulerEvent, Trigger},
    },
    session::SessionEvent,
    trace::{CaptureEvent, OutputKind, RecordedEvent},
};
use traffic_recording_store::{
    session::{PrimaryEventKind, ReplayEvent},
    session_timeline::query,
};
use uuid::Uuid;

#[derive(Debug, Serialize)]
pub struct SessionEventPage {
    pub recording_id: String,
    pub events: Vec<RecordedEvent<Event>>,
    pub next_after_sequence: Option<u64>,
}

#[derive(Debug)]
pub struct SessionEventQuery {
    pub from_sequence: u64,
    pub after_sequence: u64,
    pub window_ms: Option<u64>,
    pub limit: usize,
    pub payload: bool,
    pub with_push_event: bool,
    pub event_type: Option<ApplicationEvent>,
    pub selected: BTreeSet<u64>,
}

#[derive(Clone, Copy, Debug)]
pub enum ApplicationEvent {
    Scheduler,
    SourceTimer,
}

impl ApplicationEvent {
    fn matches(self, event: &query::Event<'_>) -> bool {
        match (self, event) {
            (Self::Scheduler, query::Event::Primary(row)) => {
                row.kind() == PrimaryEventKind::Scheduler
            }
            (Self::SourceTimer, query::Event::Timer(_)) => true,
            _ => false,
        }
    }
}

pub fn events(root: &Path, query: SessionEventQuery) -> Result<SessionEventPage> {
    ensure!(
        (1..=200).contains(&query.limit),
        "event page limit must be between 1 and 200"
    );
    let mut source = query::Events::open(root)?;
    let mut page = SessionEventPage {
        recording_id: source.run_id().to_owned(),
        events: Vec::with_capacity(query.limit),
        next_after_sequence: None,
    };
    let Some(after) = query.after_sequence.checked_add(1) else {
        return Ok(page);
    };
    let start = query.from_sequence.max(after);
    let mut selected =
        (!query.selected.is_empty()).then(|| query.selected.range(start..).copied().peekable());
    let mut hidden_pushes =
        (!query.with_push_event && selected.is_none() && query.event_type.is_none())
            .then(Pushes::default);
    let mut end = None;
    loop {
        let mut wanted = match &mut selected {
            Some(positions) => match positions.peek() {
                Some(&next) => next,
                None => break,
            },
            None => start,
        };
        // Pagination never moves the original window's time origin.
        if query.window_ms.is_some() && end.is_none() {
            wanted = query.from_sequence;
        }
        if source.skip_before(wanted)?
            && let Some(pushes) = &mut hidden_pushes
        {
            pushes.skipped_before = wanted;
            pushes.active.clear();
            pushes.earlier.clear();
        }
        let Some(RecordedEvent {
            sequence,
            offset_micros,
            event,
        }) = source.next_event()?
        else {
            break;
        };
        if let Some(ms) = query.window_ms
            && sequence >= query.from_sequence
        {
            let last =
                end.get_or_insert_with(|| offset_micros.saturating_add(ms.saturating_mul(1000)));
            if offset_micros > *last {
                break;
            }
        }
        if let Some(positions) = &mut selected {
            while positions.next_if(|&next| next < sequence).is_some() {}
            if positions.next_if_eq(&sequence).is_none() {
                continue;
            }
        }
        if query.event_type.is_some_and(|kind| !kind.matches(&event)) {
            continue;
        }
        // Track admissions even when a sequential reader has not yet reached
        // the page. After a seek resolve older admissions from their exact row.
        let event = match event {
            query::Event::Dependency(capture) => {
                if let Some(pushes) = &mut hidden_pushes
                    && pushes.hidden(&mut source, &capture)?
                {
                    continue;
                }
                query::Event::Dependency(capture)
            }
            other => other,
        };
        if sequence < start {
            continue;
        }
        if page.events.len() == query.limit {
            page.next_after_sequence = page.events.last().map(|row| row.sequence);
            break;
        }
        let event = match event {
            query::Event::Timer(timer) => Event::Source(SessionEvent::SourceTimer { timer }),
            query::Event::Dependency(event) => Event::Dependency(event),
            query::Event::Primary(primary) => {
                let event = primary.decode()?;
                if query.payload {
                    Event::Source(event.into_event())
                } else {
                    summary(event)?
                }
            }
        };
        page.events.push(RecordedEvent {
            sequence,
            offset_micros,
            event,
        });
    }
    Ok(page)
}

#[derive(Default)]
struct Pushes {
    active: HashSet<u64>,
    skipped_before: u64,
    earlier: HashMap<u64, bool>,
}

impl Pushes {
    fn hidden(&mut self, source: &mut query::Events, event: &CaptureEvent) -> Result<bool> {
        let Some(sequence) = event.dependency_sequence() else {
            return Ok(false);
        };
        if sequence < self.skipped_before {
            // A streamed response can span a full page. Seek its admission
            // at most once, even when the original request is far away.
            if let Some(&hidden) = self.earlier.get(&sequence) {
                return Ok(hidden);
            }
            let hidden = source.is_notification(sequence)?;
            self.earlier.insert(sequence, hidden);
            return Ok(hidden);
        }
        Ok(match event {
            CaptureEvent::MessageStarted { .. } => {
                self.active.insert(sequence);
                true
            }
            // Only a successful wire End may suppress the capture terminal.
            // A failed delivery still has a terminal row to hide.
            CaptureEvent::Terminal { .. }
            | CaptureEvent::Output {
                output: OutputKind::End,
                ..
            } => self.active.remove(&sequence),
            _ => self.active.contains(&sequence),
        })
    }
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum Event {
    Source(SessionEvent),
    Dependency(CaptureEvent),
    Summary(Summary),
}

#[derive(Debug, Serialize)]
#[serde(tag = "event_type", rename_all = "snake_case")]
pub enum Summary {
    PrimaryRequest {
        exchange: Uuid,
        method: String,
        path: String,
    },
    PrimaryResponseHeaders {
        exchange: Uuid,
        status: Option<u16>,
    },
    PrimaryResponsePart {
        exchange: Uuid,
        part: u64,
        encoded_bytes: usize,
    },
    PrimaryResponseTrailers {
        exchange: Uuid,
    },
    Scheduler {
        job: JobSummary,
    },
}

fn summary(event: ReplayEvent) -> Result<Event> {
    use SessionEvent::*;
    let event = match event {
        ReplayEvent::ResponsePart {
            exchange,
            part,
            data,
        } => {
            return Ok(Event::Summary(Summary::PrimaryResponsePart {
                exchange,
                part,
                encoded_bytes: base64::encoded_len(data.len(), true)
                    .context("HTTP part size overflow")?,
            }));
        }
        ReplayEvent::Event(event) => event,
    };
    Ok(Event::Summary(match event {
        PrimaryRequest { exchange, request } => {
            let uri: http::Uri = request["uri"]
                .as_str()
                .context("missing primary URI")?
                .parse()?;
            Summary::PrimaryRequest {
                exchange,
                method: request["method"]
                    .as_str()
                    .context("missing primary method")?
                    .to_owned(),
                path: uri.path().to_owned(),
            }
        }
        PrimaryResponseHeaders { exchange, response } => Summary::PrimaryResponseHeaders {
            exchange,
            status: serde_json::from_value(response["status"].clone())?,
        },
        PrimaryResponsePart {
            exchange,
            part,
            data_base64,
        } => Summary::PrimaryResponsePart {
            exchange,
            part,
            encoded_bytes: data_base64.len(),
        },
        PrimaryResponseTrailers { exchange, .. } => Summary::PrimaryResponseTrailers { exchange },
        Scheduler { job } => Summary::Scheduler { job: (*job).into() },
        SourceStart
        | Ready
        | Stop
        | SourceExit { .. }
        | PrimaryResponseEnd { .. }
        | PrimaryCancel { .. }
        | SourceTimer { .. } => return Ok(Event::Source(event)),
    }))
}

// Whitelist public job metadata. Extending Action must never implicitly expose
// application-provided payloads in ordinary event pages.
#[derive(Debug, Serialize)]
pub struct JobSummary {
    context: RequestObservation,
    name: String,
    action: JobAction,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum JobAction {
    Register {
        trigger: Trigger,
    },
    Submit {
        id: String,
        attempt: u32,
        periodic: bool,
        delay_ms: u64,
    },
    Start {
        id: String,
        attempt: u32,
        backlog: bool,
    },
    Finish {
        id: String,
        attempt: u32,
        status: Outcome,
    },
    Revoke {
        id: String,
        attempt: u32,
        backlog: bool,
    },
}

impl From<SchedulerEvent> for JobSummary {
    fn from(job: SchedulerEvent) -> Self {
        let action = match job.action {
            Action::Register { trigger, .. } => JobAction::Register { trigger },
            Action::Submit {
                id,
                attempt,
                periodic,
                delay_ms,
                ..
            } => JobAction::Submit {
                id,
                attempt,
                periodic,
                delay_ms,
            },
            Action::Start {
                id,
                attempt,
                backlog,
                ..
            } => JobAction::Start {
                id,
                attempt,
                backlog,
            },
            Action::Finish {
                id,
                attempt,
                status,
                ..
            } => JobAction::Finish {
                id,
                attempt,
                status,
            },
            Action::Revoke {
                id,
                attempt,
                backlog,
            } => JobAction::Revoke {
                id,
                attempt,
                backlog,
            },
        };
        Self {
            context: job.context,
            name: job.name,
            action,
        }
    }
}
