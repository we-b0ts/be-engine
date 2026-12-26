//! Inspect a sealed timeline in Source order. Primary documents and body
//! segments stay unopened until the caller selects a row for display.

use std::{
    io::{BufReader, Read},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use traffic_model::{
    observation::timer::SourceTimerEvent,
    trace::{CaptureEvent, RecordedEvent},
};

use super::{SessionTimelineEvent, Timeline};
use crate::{
    session::{self, PrimaryEventKind, ReplayEvent},
    session_integrity,
    source::{
        recording::{self, ReadPurpose},
        segment_window::SegmentWindow,
    },
};

pub struct Events {
    timeline: Timeline<BufReader<Box<dyn Read + Send>>>,
    segments: SegmentWindow,
    run_id: String,
}

pub enum Event<'a> {
    Primary(Primary<'a>),
    Timer(SourceTimerEvent),
    Dependency(CaptureEvent),
}

pub struct Primary<'a> {
    kind: PrimaryEventKind,
    sequence: u64,
    epoch: uuid::Uuid,
    fields: &'a [u8],
    segments: &'a mut SegmentWindow,
}

impl Primary<'_> {
    pub fn kind(&self) -> PrimaryEventKind {
        self.kind
    }

    pub fn decode(self) -> Result<ReplayEvent> {
        session::decode(
            self.kind,
            self.sequence,
            self.fields,
            self.epoch,
            self.segments,
        )
        .with_context(|| format!("decode primary event at Source sequence {}", self.sequence))
    }
}

impl Events {
    pub fn open(root: &Path) -> Result<Self> {
        let (root, manifest) = recording::manifest(root)?;
        ensure!(
            manifest.readable_session(),
            "Source session capture is incomplete"
        );
        // A diagnostic boundary limits Replay, never inspection of the excluded tail.
        let purpose = if manifest.coverage.replay_stop_before.is_some() {
            ReadPurpose::Evidence
        } else {
            ReadPurpose::Replay
        };
        let input = session_integrity::events_with(&root, &manifest, purpose)?;
        Ok(Self {
            timeline: Timeline::new(
                BufReader::with_capacity(64 * 1024, input),
                manifest.run_epoch,
                None,
                Default::default(),
            ),
            segments: SegmentWindow::new_copying(root)
                .with_manifest(&manifest, ReadPurpose::Replay),
            run_id: manifest.run_id,
        })
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    pub fn next_event(&mut self) -> Result<Option<RecordedEvent<Event<'_>>>> {
        let Some(row) = self.timeline.advance()? else {
            return Ok(None);
        };
        let event = match row {
            SessionTimelineEvent::Primary(row) => Event::Primary(Primary {
                kind: row.event,
                sequence: row.sequence,
                epoch: self.timeline.epoch,
                fields: session::parse_prefix(&self.timeline.row)?.3,
                segments: &mut self.segments,
            }),
            SessionTimelineEvent::Timer(row) => Event::Timer(row.event),
            SessionTimelineEvent::Dependency(row) => Event::Dependency(row.event),
            SessionTimelineEvent::ClockAnchor { .. } => {
                unreachable!("queries have no clock anchors")
            }
        };
        let (sequence, offset_micros) = self.timeline.previous;
        Ok(Some(RecordedEvent {
            sequence,
            offset_micros,
            event,
        }))
    }
}
