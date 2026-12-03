//! Private, value-free evidence for admitted dependency request header differences.
use std::{
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde::Serialize;
use uuid::Uuid;

const MAX_ROWS: usize = 16_384;
const MAX_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub(super) struct Summary {
    pub(super) first_sequence: u64,
    count: usize,
    retained: usize,
    evidence: PathBuf,
}

#[derive(Serialize)]
struct Row<'a> {
    sequence: u64,
    header: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_observation_id: Option<Uuid>,
}

#[derive(Debug)]
pub(super) struct Findings {
    evidence: PathBuf,
    rows: Option<File>,
    bytes: usize,
    pub(super) summary: Option<Summary>,
}

impl Findings {
    pub(super) async fn prepare(report: &Path) -> Result<Self> {
        let stem = report
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or("replay-report");
        let evidence = report.with_file_name(format!("{stem}-deferred-http-header-findings.jsonl"));
        match tokio::fs::remove_file(&evidence).await {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error).context("clear stale HTTP header repair evidence"),
        }
        Ok(Self {
            evidence,
            rows: None,
            bytes: 0,
            summary: None,
        })
    }

    pub(super) fn record(
        &mut self,
        sequence: u64,
        headers: &[String],
        target_observation_id: Option<Uuid>,
    ) -> Result<()> {
        if headers.is_empty() {
            return Ok(());
        }
        let mut summary = self.summary.clone().unwrap_or_else(|| Summary {
            first_sequence: sequence,
            count: 0,
            retained: 0,
            evidence: self.evidence.clone(),
        });
        let mut payload = Vec::new();
        if summary.retained == summary.count {
            for header in headers.iter().take(MAX_ROWS - summary.retained) {
                let row = serde_json::to_vec(&Row {
                    sequence,
                    header,
                    target_observation_id,
                })?;
                if self.bytes + payload.len() + row.len() + 1 > MAX_BYTES {
                    break;
                }
                payload.extend_from_slice(&row);
                payload.push(b'\n');
                summary.retained += 1;
            }
        }
        if !payload.is_empty() {
            let rows = match &mut self.rows {
                Some(rows) => rows,
                None => {
                    if let Some(parent) = self.evidence.parent() {
                        std::fs::create_dir_all(parent)
                            .context("create HTTP header repair evidence directory")?;
                    }
                    self.rows.insert(
                        OpenOptions::new()
                            .create_new(true)
                            .write(true)
                            .mode(0o600)
                            .open(&self.evidence)
                            .context("create HTTP header repair evidence")?,
                    )
                }
            };
            rows.write_all(&payload)
                .context("write HTTP header repair evidence")?;
            self.bytes += payload.len();
        }
        summary.count += headers.len();
        self.summary = Some(summary);
        Ok(())
    }
}
