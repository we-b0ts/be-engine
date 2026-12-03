//! Bounded, value-free response differences kept beside managed attempt progress.
use std::{
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde::Serialize;
use traffic_engine_e2e_contract::E2eEventSessionDeferredFindings;

use crate::primary_protocol::assertion::OptionalDifference;

const MAX_RETAINED: usize = 16_384;
const MAX_RETAINED_BYTES: usize = 16 * 1024 * 1024;

pub(super) struct DeferredFindings {
    path: PathBuf,
    evidence: Option<File>,
    bytes: usize,
    pub(super) summary: Option<E2eEventSessionDeferredFindings>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primary_protocol::assertion::OptionalState;

    #[test]
    fn deferred_evidence_retains_sequence_and_bounded_value_free_rows() -> Result<()> {
        let attempt = tempfile::tempdir()?;
        let mut findings = DeferredFindings::new(attempt.path());
        let difference = |pointer: &str| OptionalDifference {
            pointer: pointer.into(),
            source: OptionalState::Null,
            target: OptionalState::Missing,
        };
        assert!(!findings.record(2, &[], &[])?);
        assert!(findings.record(3, &[], &["content-disposition".into()])?);
        assert!(!findings.record(7, &[difference("/second")], &[])?);
        findings.bytes = MAX_RETAINED_BYTES;
        assert!(!findings.record(9, &[difference("/truncated")], &[])?);
        let summary = findings.summary.unwrap();
        assert_eq!(summary.first_sequence, 3);
        assert_eq!(summary.count, 3);
        assert_eq!(summary.retained, 2);
        let raw = std::fs::read_to_string(summary.evidence)?;
        let rows = raw
            .lines()
            .map(serde_json::from_str::<serde_json::Value>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        assert_eq!(
            rows,
            [
                serde_json::json!({"sequence":3,"header":"content-disposition"}),
                serde_json::json!({"sequence":7,"pointer":"/second","source":"null","target":"missing"}),
            ]
        );
        Ok(())
    }
}

#[derive(Serialize)]
struct EvidenceRow<'a> {
    sequence: u64,
    #[serde(flatten)]
    difference: EvidenceDifference<'a>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum EvidenceDifference<'a> {
    Optional(&'a OptionalDifference),
    Header { header: &'a str },
}

impl DeferredFindings {
    pub(super) fn new(attempt: &Path) -> Self {
        Self {
            path: attempt.join("deferred-response-findings.jsonl"),
            evidence: None,
            bytes: 0,
            summary: None,
        }
    }

    pub(super) fn record(
        &mut self,
        sequence: u64,
        differences: &[OptionalDifference],
        headers: &[String],
    ) -> Result<bool> {
        if differences.is_empty() && headers.is_empty() {
            return Ok(false);
        }
        let first = self.summary.is_none();
        let mut summary = self
            .summary
            .clone()
            .unwrap_or_else(|| E2eEventSessionDeferredFindings {
                first_sequence: sequence,
                count: 0,
                retained: 0,
                evidence: self.path.clone(),
            });
        let evidence = match &mut self.evidence {
            Some(evidence) => evidence,
            None => self.evidence.insert(
                OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&self.path)
                    .context("create deferred response findings evidence")?,
            ),
        };
        let mut bytes = Vec::new();
        // Keep one readable prefix even when findings exceed the artifact bounds.
        if summary.count == summary.retained {
            let rows = differences.iter().map(EvidenceDifference::Optional).chain(
                headers
                    .iter()
                    .map(|header| EvidenceDifference::Header { header }),
            );
            for difference in rows.take(MAX_RETAINED - summary.retained) {
                let row = serde_json::to_vec(&EvidenceRow {
                    sequence,
                    difference,
                })?;
                if self.bytes + bytes.len() + row.len() + 1 > MAX_RETAINED_BYTES {
                    break;
                }
                bytes.extend(row);
                bytes.push(b'\n');
                summary.retained += 1;
            }
        }
        evidence
            .write_all(&bytes)
            .context("write deferred response findings evidence")?;
        self.bytes += bytes.len();
        summary.count += differences.len() + headers.len();
        self.summary = Some(summary);
        Ok(first)
    }
}
