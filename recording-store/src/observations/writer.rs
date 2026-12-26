//! Both logs share the original socket receipt sequence. Digest each exact
//! frame at append time and publish identities only after both flushes.
use anyhow::{Result, ensure};
use std::{
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use tokio::io::{AsyncWriteExt, BufWriter};
use traffic_model::{
    observation::source::{Event, MAX_FRAME_BYTES, Row, Stream},
    recording::LedgerFileIdentity,
};

use crate::writer::FileDigest;

struct Log {
    file: BufWriter<tokio::fs::File>,
    digest: FileDigest,
}

impl Log {
    fn create(root: &Path, stream: Stream) -> Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(root.join(stream.name()))?;
        Ok(Self {
            file: BufWriter::with_capacity(64 * 1024, tokio::fs::File::from_std(file)),
            digest: FileDigest::default(),
        })
    }

    async fn finish(mut self, stream: Stream) -> Result<LedgerFileIdentity> {
        self.file.flush().await?;
        ensure!(
            self.file.get_ref().metadata().await?.len() == self.digest.length(),
            "incomplete Source observation log {}",
            stream.name()
        );
        Ok(self.digest.identity(stream.name()))
    }
}

pub struct ObservationWriter {
    root: PathBuf,
    activity: Log,
    generated: Log,
    sequence: u64,
    frame: Vec<u8>,
}

/// Only a writer that finished both logs can supply recording identities.
pub struct ObservationFiles {
    root: PathBuf,
    files: [LedgerFileIdentity; 2],
}

impl ObservationFiles {
    pub fn into_identities(self, root: &Path) -> Result<[LedgerFileIdentity; 2]> {
        ensure!(
            self.root == root,
            "Source observations belong to a different recording"
        );
        Ok(self.files)
    }
}

impl ObservationWriter {
    pub fn create(root: &Path) -> Result<Self> {
        Ok(Self {
            root: root.to_owned(),
            activity: Log::create(root, Stream::Activity)?,
            generated: Log::create(root, Stream::Generated)?,
            sequence: 0,
            frame: Vec::with_capacity(MAX_FRAME_BYTES),
        })
    }

    pub fn next_sequence(&self) -> u64 {
        self.sequence + 1
    }

    /// The socket collector validates the complete event (including any
    /// provider-specific selector) before it enters this ordered stream.
    pub async fn append(&mut self, event: Event, received_offset_micros: u64) -> Result<()> {
        self.frame.clear();
        let sequence = self.next_sequence();
        let log = match event.stream() {
            Stream::Activity => &mut self.activity,
            Stream::Generated => &mut self.generated,
        };
        serde_json::to_writer(
            &mut self.frame,
            &Row {
                sequence,
                received_offset_micros: Some(received_offset_micros),
                event,
            },
        )?;
        self.frame.push(b'\n');
        ensure!(
            self.frame.len() <= MAX_FRAME_BYTES,
            "stored Source observation exceeds the frame limit"
        );
        log.file.write_all(&self.frame).await?;
        log.digest.observe(&self.frame);
        self.sequence = sequence;
        Ok(())
    }

    pub async fn finish(self) -> Result<ObservationFiles> {
        let activity = self.activity.finish(Stream::Activity).await?;
        let generated = self.generated.finish(Stream::Generated).await?;
        Ok(ObservationFiles {
            root: self.root,
            files: [activity, generated],
        })
    }
}
