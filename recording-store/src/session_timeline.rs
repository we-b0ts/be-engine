//! Sequential access to the sealed Session timeline without opening payloads.

use std::{
    collections::HashSet,
    io::{BufRead, BufReader},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use traffic_model::{
    observation::timer::{SOURCE_TIMER_KIND, SourceTimerEvent},
    trace::{CaptureEvent, RecordedEvent},
};

use crate::{event_format, session, source::recording};

#[cfg(test)]
mod benchmark;
mod position;
pub mod query;

/// A diagnostic stop is reported only after the preceding replay events drain.
#[derive(Debug)]
pub struct PartialReplayStop(pub u64);
impl std::fmt::Display for PartialReplayStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "partial Replay reached excluded Source sequence {} (incomplete recording)",
            self.0
        )
    }
}
impl std::error::Error for PartialReplayStop {}

pub enum SessionTimelineEvent {
    Primary(RecordedEvent<session::PrimaryEventKind>),
    Dependency(RecordedEvent<CaptureEvent>),
    Timer(RecordedEvent<SourceTimerEvent>),
    /// A metadata-only row referenced by a replay clock, never a wire event.
    ClockAnchor {
        sequence: u64,
        offset_micros: u64,
    },
}

pub fn read(root: &Path) -> Result<impl Iterator<Item = Result<SessionTimelineEvent>> + use<>> {
    read_with(root, recording::ReadPurpose::Evidence)
}

pub fn read_for_replay(
    root: &Path,
) -> Result<impl Iterator<Item = Result<SessionTimelineEvent>> + use<>> {
    read_with(root, recording::ReadPurpose::Replay)
}

/// Read the clock origin from the sealed terms header without loading its dictionary.
pub fn clock_origin_micros(root: &Path) -> Result<Option<i64>> {
    use std::io::{ErrorKind, Read};
    let file = match std::fs::File::open(root.join(crate::dependency_columns::FILE)) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut header = String::new();
    BufReader::new(file.take(128)).read_line(&mut header)?;
    let (anchor, _) = header
        .split_once('\t')
        .context("missing recording clock origin")?;
    Ok(Some(
        chrono::DateTime::parse_from_rfc3339(anchor)?.timestamp_micros(),
    ))
}

/// Yield individual timer transitions for the startup index. An unknown count
/// requires scanning. A known zero is checked again on the wire timeline.
pub fn timers_for_replay(
    root: &Path,
    timer_rows: Option<u64>,
) -> Result<impl Iterator<Item = Result<RecordedEvent<SourceTimerEvent>>> + use<>> {
    let (mut input, _, stop) = timeline_reader(root, recording::ReadPurpose::Replay)?;
    let mut buffer = Vec::new();
    let mut finished = timer_rows == Some(0);
    let mut remaining = TimerCount(timer_rows);
    Ok(std::iter::from_fn(move || {
        if finished {
            return None;
        }
        let next = next_timer(&mut input, &mut buffer, stop, &mut remaining);
        finished = !matches!(next, Ok(Some(_)));
        next.transpose()
    }))
}

fn next_timer(
    input: &mut impl BufRead,
    buffer: &mut Vec<u8>,
    stop: Option<u64>,
    remaining: &mut TimerCount,
) -> Result<Option<RecordedEvent<SourceTimerEvent>>> {
    loop {
        buffer.clear();
        if input.read_until(b'\n', buffer)? == 0 {
            remaining.finish()?;
            return Ok(None);
        }
        let row = event_format::Row::parse(buffer)?;
        if stop.is_some_and(|s| row.sequence >= s) {
            // The sealed count describes the entire journal, not just the
            // playable prefix. Keep its open registrations for the stop gate.
            return Ok(None);
        }
        if row.kind == SOURCE_TIMER_KIND.as_bytes() {
            remaining.observe(row.sequence)?;
            return timer_event(row.sequence, row.offset_micros, row.payload()).map(Some);
        }
    }
}

#[derive(Default)]
struct TimerCount(Option<u64>);

impl TimerCount {
    fn observe(&mut self, sequence: u64) -> Result<()> {
        if let Some(rows) = &mut self.0 {
            *rows = rows
                .checked_sub(1)
                .with_context(|| format!("unexpected Source timer at sequence {sequence}"))?;
        }
        Ok(())
    }

    fn finish(&self) -> Result<()> {
        ensure!(
            self.0.is_none_or(|rows| rows == 0),
            "missing Source timers from Session summary"
        );
        Ok(())
    }
}

fn timer_event(
    sequence: u64,
    offset_micros: u64,
    payload: &[u8],
) -> Result<RecordedEvent<SourceTimerEvent>> {
    let event: SourceTimerEvent = serde_json::from_slice(payload)
        .with_context(|| format!("decode Source timer at sequence {sequence}"))?;
    ensure!(
        event.is_valid(),
        "invalid Source timer at sequence {sequence}"
    );
    Ok(RecordedEvent {
        sequence,
        offset_micros,
        event,
    })
}

pub(crate) fn read_with(
    root: &Path,
    purpose: recording::ReadPurpose,
) -> Result<impl Iterator<Item = Result<SessionTimelineEvent>> + use<>> {
    read_anchored(root, purpose, Default::default(), None)
}

/// Preserve requested clock positions even on rows omitted from the wire timeline.
pub fn read_for_replay_with_anchors(
    root: &Path,
    anchors: HashSet<u64>,
    timer_rows: Option<u64>,
) -> Result<impl Iterator<Item = Result<SessionTimelineEvent>> + use<>> {
    read_anchored(root, recording::ReadPurpose::Replay, anchors, timer_rows)
}

fn read_anchored(
    root: &Path,
    purpose: recording::ReadPurpose,
    anchors: HashSet<u64>,
    timer_rows: Option<u64>,
) -> Result<impl Iterator<Item = Result<SessionTimelineEvent>> + use<>> {
    let (mut input, epoch, stop) = timeline_reader(root, purpose)?;
    let mut timeline = Timeline::new(epoch, stop, anchors);
    timeline.remaining_timers = TimerCount(timer_rows);
    let mut finished = false;
    Ok(std::iter::from_fn(move || {
        if finished {
            return None;
        }
        let result = timeline.advance(&mut input);
        finished = !matches!(result, Ok(Some(_)));
        result.transpose()
    }))
}

// Replay consumes row metadata. Diagnostic queries may also decode the current
// primary row before advancing. Both paths share ordering and timer validation.
struct Timeline {
    epoch: uuid::Uuid,
    stop: Option<u64>,
    anchors: HashSet<u64>,
    previous: (u64, u64),
    saw_primary: bool,
    remaining_timers: TimerCount,
    row: Vec<u8>,
}

impl Timeline {
    fn new(epoch: uuid::Uuid, stop: Option<u64>, anchors: HashSet<u64>) -> Self {
        Self {
            epoch,
            stop,
            anchors,
            previous: (0, 0),
            saw_primary: false,
            remaining_timers: TimerCount::default(),
            row: Vec::new(),
        }
    }

    fn advance(&mut self, input: &mut impl BufRead) -> Result<Option<SessionTimelineEvent>> {
        loop {
            self.row.clear();
            if input.read_until(b'\n', &mut self.row)? == 0 {
                ensure!(
                    self.stop.is_none(),
                    "partial Replay boundary lies beyond the Source timeline"
                );
                ensure!(self.saw_primary, "Source session has no primary timeline");
                self.remaining_timers.finish()?;
                return Ok(None);
            }
            let row = event_format::Row::parse(&self.row)?;
            let event_format::Row {
                sequence,
                offset_micros,
                kind,
                ..
            } = row;
            ensure!(
                sequence > self.previous.0 && offset_micros >= self.previous.1,
                "unordered session event {sequence}"
            );
            if let Some(limit) = self.stop
                && sequence >= limit
            {
                ensure!(
                    sequence == limit,
                    "partial Replay boundary {limit} is not a recorded sequence"
                );
                return Err(PartialReplayStop(limit).into());
            }
            self.previous = (sequence, offset_micros);
            if let Some(event) = session::primary_kind(kind) {
                ensure!(
                    self.saw_primary || matches!(event, session::PrimaryEventKind::SourceStart),
                    "Source session does not start with a process launch"
                );
                self.saw_primary = true;
                return Ok(Some(SessionTimelineEvent::Primary(RecordedEvent {
                    sequence,
                    offset_micros,
                    event,
                })));
            }
            if kind == SOURCE_TIMER_KIND.as_bytes() {
                ensure!(self.saw_primary, "Source timer preceded Source launch");
                self.remaining_timers.observe(sequence)?;
                return Ok(Some(SessionTimelineEvent::Timer(timer_event(
                    sequence,
                    offset_micros,
                    row.payload(),
                )?)));
            }
            if let Some(event) = dependency_or_anchor(row, self.epoch, &self.anchors)
                .with_context(|| format!("parse session event {sequence}"))?
            {
                return Ok(Some(event));
            }
        }
    }
}

fn timeline_reader(
    root: &Path,
    purpose: recording::ReadPurpose,
) -> Result<(
    BufReader<impl std::io::Read + Send + use<>>,
    uuid::Uuid,
    Option<u64>,
)> {
    let (root, manifest) = recording::manifest(root)?;
    ensure!(
        manifest.readable_session(),
        "Source session capture is incomplete"
    );
    ensure!(
        manifest
            .files
            .iter()
            .any(|file| file.path == session::FILE && file.length > 0),
        "sealed recording has no session event stream"
    );
    let input = crate::session_integrity::events_with(&root, &manifest, purpose)?;
    Ok((
        BufReader::with_capacity(64 * 1024, input),
        manifest.run_epoch,
        manifest
            .coverage
            .replay_stop_before
            .filter(|_| purpose == recording::ReadPurpose::Replay)
            .map(|s| s.get()),
    ))
}

fn dependency_or_anchor(
    row: event_format::Row<'_>,
    epoch: uuid::Uuid,
    anchors: &HashSet<u64>,
) -> Result<Option<SessionTimelineEvent>> {
    if let Some(event) = row.stream_event(epoch)? {
        return Ok(Some(SessionTimelineEvent::Dependency(event)));
    }
    Ok(anchors
        .contains(&row.sequence)
        .then_some(SessionTimelineEvent::ClockAnchor {
            sequence: row.sequence,
            offset_micros: row.offset_micros,
        }))
}

#[test]
fn only_anchored_descriptors_retain_their_exact_clock_position() {
    let epoch = uuid::Uuid::nil();
    for kind in ["notification", "dependency", "observation"] {
        let row = format!("42\t230\t{kind}\t...\n");
        let row = event_format::Row::parse(row.as_bytes()).unwrap();
        assert!(
            dependency_or_anchor(row, epoch, &[43].into())
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            dependency_or_anchor(row, epoch, &[42].into()).unwrap(),
            Some(SessionTimelineEvent::ClockAnchor {
                sequence: 42,
                offset_micros: 230
            })
        ));
    }
    let row = b"42\t230\tmessage_started\n";
    assert!(matches!(
        dependency_or_anchor(event_format::Row::parse(row).unwrap(), epoch, &[42].into()).unwrap(),
        Some(SessionTimelineEvent::Dependency(_))
    ));
}
