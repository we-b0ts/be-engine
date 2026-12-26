//! Bounded coordinator evidence. Apply cursors and visibility to the ordered
//! metadata stream before opening any selected HTTP or scheduler payload.

use std::{
    collections::{BTreeSet, HashSet},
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
    let mut hidden_pushes =
        (!query.with_push_event && query.selected.is_empty() && query.event_type.is_none())
            .then(HashSet::<u64>::new);
    let mut end = None;
    while let Some(RecordedEvent {
        sequence,
        offset_micros,
        event,
    }) = source.next_event()?
    {
        if query.selected.last().is_some_and(|&last| sequence > last) {
            break;
        }
        // An admission can precede the page or even the requested time window.
        let hidden = matches!(&event, query::Event::Dependency(capture)
            if hidden_pushes.as_mut().is_some_and(|pushes| is_push_event(pushes, capture)));
        if sequence < query.from_sequence {
            continue;
        }
        if let Some(ms) = query.window_ms {
            let last =
                end.get_or_insert_with(|| offset_micros.saturating_add(ms.saturating_mul(1000)));
            if offset_micros > *last {
                break;
            }
        }
        if hidden
            || query.event_type.is_some_and(|kind| !kind.matches(&event))
            || sequence <= query.after_sequence
            || (!query.selected.is_empty() && !query.selected.contains(&sequence))
        {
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
        if query.selected.last() == Some(&sequence) {
            break;
        }
    }
    Ok(page)
}

fn is_push_event(pushes: &mut HashSet<u64>, event: &CaptureEvent) -> bool {
    let Some(sequence) = event.dependency_sequence() else {
        return false;
    };
    match event {
        CaptureEvent::MessageStarted { .. } => {
            pushes.insert(sequence);
            true
        }
        // A sealed stream can omit capture termination after a wire terminal.
        CaptureEvent::Terminal { .. }
        | CaptureEvent::Output {
            output: OutputKind::End | OutputKind::Terminated { .. },
            ..
        } => pushes.remove(&sequence),
        _ => pushes.contains(&sequence),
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
