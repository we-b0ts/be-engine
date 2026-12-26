//! Bounded working-set traversal of immutable dependency records.
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde_json::Value;

use super::compact;
use super::{FileStamp, RecordLocation, digest};
use crate::partitions;

pub struct RecordStream {
    verify: bool,
    path: PathBuf,
    pub stamp: FileStamp,
    reader: Input,
    buffer: Vec<u8>,
    materialized: Vec<u8>,
    offset: u64,
    line: usize,
    source: super::scoped::Source,
    position: usize,
    compact: Option<compact::Reader>,
}

enum Input {
    Flat(BufReader<File>),
    Partitioned(Box<partitions::Reader>, u64),
    Session(Box<dyn BufRead + Send>),
}

pub type DecodedRow<'a> = (RecordLocation, &'a [u8], Option<Value>);

impl RecordStream {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_verification(path, true)
    }

    /// Traverse a recording for Replay using its physical locations and bounds.
    pub fn open_for_replay(path: &Path) -> Result<Self> {
        Self::open_with_verification(path, false)
    }

    fn open_with_verification(path: &Path, verify: bool) -> Result<Self> {
        let source = super::scoped::resolve(path)?;
        let stamp = FileStamp::read_native(&source.path)?;
        let (reader, recording_id) = if partitions::is_directory(&source.path) {
            let records = partitions::record_count(stamp.size)?;
            let reader = Box::new(partitions::Reader::open(&source.path)?);
            let recording_id = reader.recording_id;
            (Input::Partitioned(reader, records), Some(recording_id))
        } else if compact::is_session(&source.path) {
            let (root, manifest) = super::recording::manifest(&source.path)?;
            let input: Box<dyn Read + Send> = if source.path.ends_with(crate::session::FILE) {
                let purpose = if verify {
                    super::recording::ReadPurpose::Evidence
                } else {
                    super::recording::ReadPurpose::Replay
                };
                crate::session_integrity::events_with(&root, &manifest, purpose)?
            } else if !verify {
                Box::new(crate::session_integrity::open_sized(
                    &root,
                    &manifest,
                    partitions::FILES[partitions::OBSERVATIONS],
                )?)
            } else {
                Box::new(File::open(&source.path)?)
            };
            (
                Input::Session(Box::new(BufReader::new(input))),
                Some(manifest.run_epoch),
            )
        } else {
            (
                Input::Flat(BufReader::new(File::open(&source.path)?)),
                super::compact::flat_recording_id(&source.path)?,
            )
        };
        let compact = recording_id
            .map(|id| {
                if verify {
                    compact::Reader::open(&source.path, id)
                } else {
                    compact::Reader::open_for_replay(&source.path, id)
                }
            })
            .transpose()?;
        Ok(Self {
            verify,
            path: path.to_owned(),
            stamp,
            reader,
            buffer: Vec::new(),
            materialized: Vec::new(),
            offset: 0,
            line: 0,
            source,
            position: 0,
            compact,
        })
    }

    pub fn source(&self) -> &super::scoped::Source {
        &self.source
    }

    pub fn scope_membership_sha256(&self) -> Result<Option<String>> {
        self.source.membership_sha256()
    }

    pub(super) fn uses_locations(&self) -> bool {
        self.source.locations.is_some()
            || matches!(&self.reader, Input::Partitioned(..) | Input::Session(_))
    }

    // Each result borrows the cursor's reusable read buffer.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<(RecordLocation, &[u8])>> {
        let Some(location) = self.next_row(self.verify)? else {
            return Ok(None);
        };
        if let Some(compact) = &self.compact {
            compact::encode_materialized(&compact.read(&self.buffer)?, &mut self.materialized)?;
            return Ok(Some((location, &self.materialized)));
        }
        Ok(Some((location, &self.buffer)))
    }

    /// Index builders keep the canonical materialized bytes for existing hashes,
    /// while using the decoded value directly for projection.
    pub fn next_value(&mut self) -> Result<Option<DecodedRow<'_>>> {
        self.decode_next(true)
    }

    /// Return a decoded event alongside the exact scope-hash input. As with
    /// next(), a replay-only cursor need not compute a separate row checksum.
    pub fn next_replay_value(&mut self) -> Result<Option<DecodedRow<'_>>> {
        self.decode_next(self.verify)
    }

    /// Iterate semantic events without rebuilding JSONL for compact rows.
    /// Blank rows retain their physical positions but emit no event.
    pub fn next_event(&mut self) -> Result<Option<(RecordLocation, Value)>> {
        while let Some(location) = self.next_row(self.verify)? {
            if let Some(event) = self.decode_row(location.line)? {
                return Ok(Some((location, event)));
            }
        }
        Ok(None)
    }

    fn decode_next(&mut self, record_digest: bool) -> Result<Option<DecodedRow<'_>>> {
        let Some(location) = self.next_row(record_digest)? else {
            return Ok(None);
        };
        let value = self.decode_row(location.line)?;
        if self.compact.is_some()
            && let Some(event) = &value
        {
            compact::encode_materialized(event, &mut self.materialized)?;
            return Ok(Some((location, &self.materialized, value)));
        }
        Ok(Some((location, &self.buffer, value)))
    }

    fn decode_row(&self, line: usize) -> Result<Option<Value>> {
        if let Some(compact) = &self.compact {
            return compact.read(&self.buffer).map(Some);
        }
        if self.buffer.iter().all(u8::is_ascii_whitespace) {
            return Ok(None);
        }
        serde_json::from_slice(&self.buffer)
            .map(Some)
            .with_context(|| {
                format!(
                    "invalid dependency evidence {} line {line}",
                    self.path.display()
                )
            })
    }

    pub fn next_location_for_replay(&mut self) -> Result<Option<RecordLocation>> {
        self.next_row(false)
    }

    pub fn next_session_reference_for_replay(&mut self) -> Result<Option<(u64, RecordLocation)>> {
        ensure!(
            matches!(&self.reader, Input::Session(_)),
            "expected Session dependency stream"
        );
        let Some(location) = self.next_location_for_replay()? else {
            return Ok(None);
        };
        let sequence = crate::session_records::compact_admission(&self.buffer)?;
        Ok(Some((sequence, location)))
    }

    pub(crate) fn next_filtered_session_value(
        &mut self,
        mut include: impl FnMut(&[u8]) -> Result<bool>,
    ) -> Result<Option<Value>> {
        ensure!(
            matches!(&self.reader, Input::Session(_)),
            "expected Session dependency stream"
        );
        while self.next_row(false)?.is_some() {
            if include(&self.buffer)? {
                return self
                    .compact
                    .as_ref()
                    .context("Session compact reader is missing")?
                    .read(&self.buffer)
                    .map(Some);
            }
        }
        Ok(None)
    }

    fn next_row(&mut self, record_digest: bool) -> Result<Option<RecordLocation>> {
        self.buffer.clear();
        if let Some(locations) = &self.source.locations {
            let Some(location) = locations.get(self.position).cloned() else {
                self.validate_stamp()?;
                return Ok(None);
            };
            match &mut self.reader {
                Input::Flat(reader) => {
                    reader.seek(SeekFrom::Start(location.offset))?;
                    self.buffer.resize(usize::try_from(location.length)?, 0);
                    reader.read_exact(&mut self.buffer)?;
                }
                Input::Partitioned(reader, _) => {
                    reader.read(
                        location.line,
                        Some((location.offset, location.length)),
                        &mut self.buffer,
                    )?;
                }
                Input::Session(_) => {
                    anyhow::bail!("a Session timeline does not contain Case scopes")
                }
            }
            ensure!(
                !self.verify || digest(&self.buffer) == location.sha256,
                "central dependency record checksum mismatch"
            );
            self.position += 1;
            return Ok(Some(location));
        }
        let length = match &mut self.reader {
            Input::Flat(reader) => {
                let length = reader
                    .read_until(b'\n', &mut self.buffer)
                    .with_context(|| {
                        format!("failed to read dependency evidence {}", self.path.display())
                    })? as u64;
                if length == 0 {
                    ensure!(
                        self.offset == self.stamp.size,
                        "dependency file changed during traversal"
                    );
                }
                length
            }
            Input::Partitioned(reader, records) => {
                if self.line as u64 == *records {
                    0
                } else {
                    let span = reader.read(self.line + 1, None, &mut self.buffer)?;
                    ensure!(
                        span.logical == self.offset,
                        "dependency row directory is not contiguous"
                    );
                    span.length()?
                }
            }
            Input::Session(reader) => {
                let next = crate::session_records::next_location(
                    reader,
                    &mut self.buffer,
                    &mut self.offset,
                    &mut self.line,
                    record_digest,
                )?;
                if next.is_none() {
                    self.validate_stamp()?;
                }
                return Ok(next);
            }
        };
        if length == 0 {
            self.validate_stamp()?;
            return Ok(None);
        }
        self.line += 1;
        let location = RecordLocation {
            line: self.line,
            offset: self.offset,
            length,
            sha256: if record_digest {
                digest(&self.buffer)
            } else {
                String::new()
            },
        };
        self.offset = self
            .offset
            .checked_add(length)
            .context("dependency row offset overflow")?;
        Ok(Some(location))
    }

    fn validate_stamp(&self) -> Result<()> {
        if !self.verify {
            return Ok(());
        }
        if let Some(compact) = &self.compact {
            compact.validate()?;
        }
        super::scoped::validate_stamp(&self.path, &self.stamp)
    }
}
