//! Bind native witness observations to their original semantic JSONL locations.
use super::*;
use crate::{
    dependency_index::{FileStamp, RecordLocation},
    policy_evidence::{SourceIdentity, SourceRecord},
    replay::dependencies::{SourceEvidence, SourceRecord as ReplayRecord},
};

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct IdentityFacts {
    event_type: Value,
    id: Value,
    connection_id: Value,
    sequence: Value,
    query_sequence: Value,
    capture: Option<crate::dependency::observation::CaptureMetadata>,
}
impl IdentityFacts {
    fn identity(&self, case: &str) -> SourceIdentity {
        let http = self.event_type == "http_exchange";
        SourceIdentity {
            case_id: case.into(),
            exchange_id: if http {
                self.id.as_str().map(str::to_owned)
            } else {
                None
            },
            connection_id: if http {
                None
            } else {
                self.connection_id.as_str().map(str::to_owned)
            },
            sequence: if http {
                None
            } else if self.event_type == "mysql_exchange" {
                self.query_sequence.as_u64()
            } else {
                self.sequence.as_u64()
            },
        }
    }
}

impl RequestContracts {
    #[allow(dead_code)]
    /// Register immutable Source context without admitting a runnable Target case.
    pub fn register_source_origin(&self, case: &str, directory: &Path) -> Result<()> {
        if self
            .state
            .lock()
            .expect("request contracts")
            .cases
            .contains_key(case)
        {
            return Ok(());
        }
        let raw = std::fs::read(directory.join("request.json"))?;
        let request: Value = serde_json::from_slice(&raw)?;
        let anchor = CaseAnchor::from_request(directory, &request, &self.rules);
        let mut state = self.state.lock().expect("request contracts");
        state
            .primary_protocols
            .insert(case.into(), case_plan::input_protocol(&raw));
        state
            .source_request_digests
            .insert(case.into(), crate::policy_evidence::digest(&raw));
        state.cases.entry(case.into()).or_insert(anchor);
        Ok(())
    }

    pub(super) fn register_source_records<R: ReplayRecord>(
        &self,
        case: &str,
        records: &[(usize, R)],
        evidence: SourceEvidence<'_>,
    ) -> Result<()> {
        let Some(store) = &self.witnesses else {
            return Ok(());
        };
        let path = self
            .state
            .lock()
            .expect("request contracts")
            .cases
            .get(case)
            .context("request rule has no case metadata")?
            .dependencies_path
            .clone();
        let source = crate::dependency_index::scoped::resolve(&path)?;
        source.validate()?;
        let stamp = FileStamp::read_native(&source.path)?;
        let register = |facts: IdentityFacts, location: RecordLocation| -> Result<()> {
            if facts
                .capture
                .as_ref()
                .is_some_and(|capture| capture.owner_kind() != "case")
            {
                return Ok(());
            }
            let protocol = match facts.event_type.as_str() {
                Some("mysql_exchange") => crate::policy::Protocol::Mysql,
                Some("redis_exchange") => crate::policy::Protocol::Redis,
                Some("http_exchange") => crate::policy::Protocol::Http,
                Some("memcached_exchange") => crate::policy::Protocol::Memcached,
                _ => return Ok(()),
            };
            let id = facts.identity(case);
            if id.exchange_id.is_some() || id.connection_id.is_some() && id.sequence.is_some() {
                store.register_source_record(
                    &id,
                    protocol,
                    SourceRecord::from_source(&source, stamp.clone(), location),
                )?;
            }
            Ok(())
        };
        let register_positions = |positions: &[RecordLocation]| -> Result<()> {
            ensure!(
                positions.len() == records.len(),
                "Source dependency locations and records differ"
            );
            for ((line, row), location) in records.iter().zip(positions) {
                ensure!(
                    *line == location.line,
                    "Source dependency line changed during reference preparation"
                );
                if let Some(event) = row.native_event()
                    && crate::dependency_index::proof::is_evidence(event)
                {
                    register(serde::Deserialize::deserialize(event)?, location.clone())?;
                }
            }
            Ok(())
        };
        let (index, bytes) = match evidence {
            SourceEvidence::Streamed(locations) => {
                ensure!(
                    locations.stamp == stamp
                        && locations.source.path == source.path
                        && locations.source.view == source.view,
                    "Source dependency file changed during reference preparation"
                );
                return register_positions(&locations.rows);
            }
            SourceEvidence::Indexed { index, bytes } => (index, bytes),
        };
        ensure!(
            index.stamp == stamp,
            "Source dependency file changed during reference preparation"
        );
        ensure!(
            source.view.is_some() || stamp.size == bytes.len() as u64,
            "Source dependency bytes differ from their immutable file"
        );
        if let Some(records) = &index.proof_records {
            for record in records {
                register(
                    serde::Deserialize::deserialize(&record.selector)?,
                    record.location.clone(),
                )?;
            }
            return Ok(());
        }
        if let Some(positions) = &source.locations {
            // Materialized selection offsets are not offsets into the central
            // ledger. Use the physical positions even without proof selectors.
            return register_positions(positions);
        }
        let mut offset = 0;
        for (line, raw) in bytes.split_inclusive(|b| *b == b'\n').enumerate() {
            if !raw.iter().all(u8::is_ascii_whitespace) {
                // IgnoredAny validates the remaining JSON without allocating rows.
                register(
                    serde_json::from_slice(raw)?,
                    RecordLocation {
                        line: line + 1,
                        offset,
                        length: raw.len() as u64,
                        sha256: crate::policy_evidence::digest(raw)
                            .trim_start_matches("sha256:")
                            .into(),
                    },
                )?;
            }
            offset += raw.len() as u64;
        }
        Ok(())
    }
}
