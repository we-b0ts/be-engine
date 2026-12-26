//! One writer per attempt and evidence stream. Publish the new boundary only
//! after all its bytes are visible, even when the next event is already live.
use super::{Finding, MAX_BYTES, MAX_ROW_BYTES, MAX_ROWS, Row, Summary};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
};

#[derive(Debug)]
pub struct Journal {
    path: PathBuf,
    output: Option<File>,
    summary: Option<Summary>,
}

impl Journal {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            output: None,
            summary: None,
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
        let mut bytes = Vec::new();
        let mut encoded = [0_u8; MAX_ROW_BYTES - 1];
        // Keep a single readable prefix. An oversized key should never hide
        // unrelated failures that were observed later in the same attempt.
        for finding in findings {
            let retain = summary.count == summary.retained && summary.retained < MAX_ROWS;
            summary.count += 1;
            summary.limited_responses += usize::from(finding == Finding::ResponseLimit);
            if !retain {
                continue;
            }
            let before = bytes.len();
            let mut buffer = &mut encoded[..];
            let row = Row { sequence, finding };
            match serde_json::to_writer(&mut buffer, &row) {
                Ok(()) => {
                    let len = MAX_ROW_BYTES - 1 - buffer.len();
                    bytes.extend_from_slice(&encoded[..len]);
                }
                Err(error) if error.io_error_kind() == Some(std::io::ErrorKind::WriteZero) => {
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
            if summary.bytes + bytes.len() as u64 > MAX_BYTES {
                bytes.truncate(before);
                continue;
            }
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
        }
        self.summary = Some(summary);
        Ok(first)
    }
}
