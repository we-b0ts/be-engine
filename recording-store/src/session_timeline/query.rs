//! Inspect a sealed timeline in Source order. Primary documents and body
//! segments stay unopened until the caller selects a row for display.

use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use traffic_model::{
    observation::timer::SourceTimerEvent,
    trace::{CaptureEvent, RecordedEvent},
};

use super::{SessionTimelineEvent, Timeline, position};
use crate::{
    session::{self, PrimaryEventKind, ReplayEvent},
    session_integrity,
    source::{
        recording::{self, ReadPurpose},
        segment_window::SegmentWindow,
    },
};

enum Input {
    Local {
        reader: BufReader<File>,
        length: u64,
    },
    Verified(BufReader<Box<dyn Read + Send>>),
}

pub struct Events {
    input: Input,
    timeline: Timeline,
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
        let input = if manifest.coverage.replay_stop_before.is_some() {
            Input::Verified(BufReader::new(session_integrity::events(&root, &manifest)?))
        } else {
            let file = session_integrity::open_sized(&root, &manifest, session::FILE)?;
            Input::Local {
                length: file.metadata()?.len(),
                reader: BufReader::new(file),
            }
        };
        Ok(Self {
            timeline: Timeline::new(manifest.run_epoch, None, Default::default()),
            input,
            segments: SegmentWindow::new_copying(root)
                .with_manifest(&manifest, ReadPurpose::Replay),
            run_id: manifest.run_id,
        })
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Skip a distant prefix once Source launch has been validated. A false
    /// result means the caller still sees every intervening event. Small gaps
    /// are cheaper to scan than to locate by repeated positional reads.
    pub fn skip_before(&mut self, sequence: u64) -> Result<bool> {
        let Input::Local { reader, length } = &mut self.input else {
            return Ok(false);
        };
        if !self.timeline.saw_primary || sequence.saturating_sub(self.timeline.previous.0) <= 256 {
            return Ok(false);
        }
        position::advance_to(reader, *length, sequence)?;
        Ok(true)
    }

    /// Resolve an admission skipped by a local page seek without consuming
    /// the caller's next row or changing the chronological validation state.
    pub fn is_notification(&mut self, admission: u64) -> Result<bool> {
        let Input::Local { reader, .. } = &mut self.input else {
            anyhow::bail!("authenticated timeline must observe admissions in order");
        };
        let resume = reader.stream_position()?;
        reader.rewind()?;
        ensure!(
            position::advance_to(reader, resume, admission)? == Some(admission),
            "missing Source admission {admission}"
        );
        let mut row = Vec::new();
        reader.read_until(b'\n', &mut row)?;
        reader.seek(SeekFrom::Start(resume))?;
        match session::parse_prefix(&row)?.2 {
            b"message_started" => Ok(true),
            b"capture_started" => Ok(false),
            _ => anyhow::bail!("invalid Source admission {admission}"),
        }
    }

    pub fn next_event(&mut self) -> Result<Option<RecordedEvent<Event<'_>>>> {
        let row = match &mut self.input {
            Input::Local { reader, .. } => self.timeline.advance(reader)?,
            Input::Verified(reader) => self.timeline.advance(reader)?,
        };
        let Some(row) = row else {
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
