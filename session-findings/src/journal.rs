//! One writer per attempt and evidence stream. Publish the new boundary only
//! after all its bytes are visible, even when the next event is already live.
use super::{Finding, MAX_BYTES, MAX_ROW_BYTES, MAX_ROWS, Row, Summary};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
};

// A run of large responses must leave room to route later failed Cases.
// One quarter of the row budget can guarantee a position for 4,096 Source
// sequences. Each needs only enough bytes for a LocationOmitted row.
const MIN_POSITIONS: usize = MAX_ROWS / 4;
const POSITION_BYTES: usize = 128;

#[derive(Debug)]
pub struct Journal {
    path: PathBuf,
    output: Option<File>,
    summary: Option<Summary>,
    covered: BTreeSet<u64>,
}

impl Journal {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            output: None,
            summary: None,
            covered: BTreeSet::new(),
        }
    }

    pub fn summary(&self) -> Option<&Summary> {
        self.summary.as_ref()
    }

    pub fn into_summary(self) -> Option<Summary> {
        self.summary
    }

    /// Returns true for the first failed assertion, for early evidence publication.
    pub fn record(
        &mut self,
        sequence: u64,
        findings: impl IntoIterator<Item = Finding>,
    ) -> Result<bool> {
        let mut findings = findings.into_iter().peekable();
        if findings.peek().is_none() {
            return Ok(false);
        }
        ensure!(sequence > 0, "a finding needs a Source sequence");
        let first = self.summary.is_none();
        let mut summary = self.summary.clone().unwrap_or_else(|| Summary {
            first_sequence: sequence,
            count: 0,
            limited_responses: 0,
            retained: 0,
            bytes: 0,
            evidence: self.path.clone(),
        });
        // Release a slot only for a new position. Never replace a published
        // row or invalidate a reader's byte offset to make space.
        let remaining = MIN_POSITIONS - self.covered.len();
        let new_position = remaining > 0 && !self.covered.contains(&sequence);
        let reserved = remaining - usize::from(new_position);
        let row_limit = MAX_ROWS - reserved;
        let byte_budget = (MAX_BYTES - summary.bytes) as usize - reserved * POSITION_BYTES;
        let mut bytes = Vec::new();
        let mut encoded = [0_u8; MAX_ROW_BYTES - 1];
        for finding in findings {
            summary.count += 1;
            summary.limited_responses += usize::from(finding == Finding::ResponseLimit);
            let room = byte_budget - bytes.len();
            if summary.retained >= row_limit || room < POSITION_BYTES {
                continue;
            }
            let capacity = room.min(MAX_ROW_BYTES) - 1;
            let mut buffer = &mut encoded[..capacity];
            let row = Row { sequence, finding };
            match serde_json::to_writer(&mut buffer, &row) {
                Ok(()) => {
                    let len = capacity - buffer.len();
                    bytes.extend_from_slice(&encoded[..len]);
                }
                Err(error) if error.io_error_kind() == Some(std::io::ErrorKind::WriteZero) => {
                    // A second placeholder cannot identify another field.
                    // Keep any remaining room for a useful location.
                    if !bytes.is_empty() || self.covered.contains(&sequence) {
                        continue;
                    }
                    serde_json::to_writer(
                        &mut bytes,
                        &Row {
                            sequence,
                            finding: Finding::LocationOmitted,
                        },
                    )?;
                }
                Err(error) => return Err(error.into()),
            }
            bytes.push(b'\n');
            ensure!(
                bytes.len() <= byte_budget,
                "Session finding exceeds its reserved space"
            );
            summary.retained += 1;
        }
        if !bytes.is_empty() {
            let output = match &mut self.output {
                Some(file) => file,
                None => {
                    if let Some(parent) = self.path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    self.output.insert(
                        OpenOptions::new()
                            .create_new(true)
                            .write(true)
                            .mode(0o600)
                            .open(&self.path)
                            .with_context(|| {
                                format!("create Session findings {}", self.path.display())
                            })?,
                    )
                }
            };
            output.write_all(&bytes).context("write Session findings")?;
            summary.bytes += bytes.len() as u64;
            if new_position {
                self.covered.insert(sequence);
            }
        }
        self.summary = Some(summary);
        Ok(first)
    }
}
