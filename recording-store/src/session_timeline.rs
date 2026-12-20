//! Sequential access to the sealed Session timeline without opening payloads.

use std::{
    io::{BufRead, BufReader},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use traffic_model::{
    observation::timer::{SOURCE_TIMER_KIND, SourceTimerEvent},
    trace::{CaptureEvent, RecordedEvent},
};

use crate::{event_format, session, source::recording};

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

/// Index timer keys before Target starts registering waits. Other rows are
/// scanned by their prefix without decoding dependency or HTTP payloads.
pub fn timers_for_replay(root: &Path) -> Result<Vec<RecordedEvent<SourceTimerEvent>>> {
    let (mut input, _, stop) = timeline_reader(root, recording::ReadPurpose::Replay)?;
    let mut row = Vec::new();
    let mut timers = Vec::new();
    while input.read_until(b'\n', &mut row)? != 0 {
        let (sequence, offset_micros, kind, payload) = session::parse_prefix(&row)?;
        if stop.is_some_and(|s| sequence >= s) {
            break;
        }
        if kind == SOURCE_TIMER_KIND.as_bytes() {
            timers.push(timer_event(sequence, offset_micros, payload)?);
        }
        row.clear();
    }
    Ok(timers)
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
    read_anchored(root, purpose, Default::default())
}

/// Preserve requested clock positions even on rows omitted from the wire timeline.
pub fn read_for_replay_with_anchors(
    root: &Path,
    anchors: std::collections::HashSet<u64>,
) -> Result<impl Iterator<Item = Result<SessionTimelineEvent>> + use<>> {
    read_anchored(root, recording::ReadPurpose::Replay, anchors)
}

fn read_anchored(
    root: &Path,
    purpose: recording::ReadPurpose,
    anchors: std::collections::HashSet<u64>,
) -> Result<impl Iterator<Item = Result<SessionTimelineEvent>> + use<>> {
    let (mut input, run_epoch, stop) = timeline_reader(root, purpose)?;
    let mut row = Vec::new();
    let mut previous = (0, 0);
    let mut saw_primary = false;
    let mut finished = false;
    Ok(std::iter::from_fn(move || {
        if finished {
            return None;
        }
        let result = (|| {
            loop {
                row.clear();
                if input.read_until(b'\n', &mut row)? == 0 {
                    ensure!(
                        stop.is_none(),
                        "partial Replay boundary lies beyond the Source timeline"
                    );
                    ensure!(saw_primary, "Source session has no primary timeline");
                    return Ok(None);
                }
                let (sequence, offset_micros, kind, payload) = session::parse_prefix(&row)?;
                ensure!(
                    sequence > previous.0 && offset_micros >= previous.1,
                    "unordered session event {sequence}"
                );
                if let Some(limit) = stop
                    && sequence >= limit
                {
                    ensure!(
                        sequence == limit,
                        "partial Replay boundary {limit} is not a recorded sequence"
                    );
                    return Err(PartialReplayStop(limit).into());
                }
                previous = (sequence, offset_micros);
                if let Some(event) = session::primary_kind(kind) {
                    ensure!(
                        saw_primary || matches!(event, session::PrimaryEventKind::SourceStart),
                        "Source session does not start with a process launch"
                    );
                    saw_primary = true;
                    return Ok(Some(SessionTimelineEvent::Primary(RecordedEvent {
                        sequence,
                        offset_micros,
                        event,
                    })));
                }
                if kind == SOURCE_TIMER_KIND.as_bytes() {
                    ensure!(saw_primary, "Source timer preceded Source launch");
                    return Ok(Some(SessionTimelineEvent::Timer(timer_event(
                        sequence,
                        offset_micros,
                        payload,
                    )?)));
                }
                if let Some(event) =
                    dependency_or_anchor(&row, run_epoch, sequence, offset_micros, &anchors)
                        .with_context(|| format!("parse session event {sequence}"))?
                {
                    return Ok(Some(event));
                }
            }
        })();
        finished = !matches!(result, Ok(Some(_)));
        result.transpose()
    }))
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
    row: &[u8],
    epoch: uuid::Uuid,
    sequence: u64,
    offset_micros: u64,
    anchors: &std::collections::HashSet<u64>,
) -> Result<Option<SessionTimelineEvent>> {
    if let Some(event) = event_format::decode_stream_event(row, epoch)? {
        return Ok(Some(SessionTimelineEvent::Dependency(event)));
    }
    Ok(anchors
        .contains(&sequence)
        .then_some(SessionTimelineEvent::ClockAnchor {
            sequence,
            offset_micros,
        }))
}

#[test]
fn only_anchored_descriptors_retain_their_exact_clock_position() {
    let epoch = uuid::Uuid::nil();
    for kind in ["notification", "dependency", "observation"] {
        let row = format!("42\t230\t{kind}\t...\n");
        assert!(
            dependency_or_anchor(row.as_bytes(), epoch, 42, 230, &[43].into())
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            dependency_or_anchor(row.as_bytes(), epoch, 42, 230, &[42].into()).unwrap(),
            Some(SessionTimelineEvent::ClockAnchor {
                sequence: 42,
                offset_micros: 230
            })
        ));
    }
    let row = b"42\t230\tmessage_started\n";
    assert!(matches!(
        dependency_or_anchor(row, epoch, 42, 230, &[42].into()).unwrap(),
        Some(SessionTimelineEvent::Dependency(_))
    ));
}
