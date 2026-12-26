//! One authenticated walk per Case and discovery page. Only events with a
//! requested identity consume the cache. Identity alone never selects a row.
use super::super::{Drafts, SOURCE_CACHE_LIMIT};
use crate::{
    dependency_index::{RecordStream, scoped},
    policy::{Protocol, Surface},
    policy_evidence::{ReportCases, SourceIdentity, WitnessRef, digest},
    rewrite::unified_rule::preflight::dependency,
};
use anyhow::Result;
use serde_json::Value;
use std::{
    cell::OnceCell,
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    path::{Path, PathBuf},
};
use traffic_protocol::evidence::MessageSide;

const CASE_CACHE_LIMIT: u64 = 16 * 1024 * 1024;

pub(super) struct PageSources {
    wanted: BTreeSet<SourceIdentity>,
    cases: BTreeMap<String, CaseSources>,
    retained: u64,
}

impl PageSources {
    pub(super) fn new(wanted: BTreeSet<SourceIdentity>) -> Self {
        Self {
            wanted,
            cases: BTreeMap::new(),
            retained: 0,
        }
    }

    pub(super) fn find(
        &mut self,
        drafts: &mut Drafts,
        cases: &ReportCases,
        directory: &Path,
        witness: &WitnessRef,
    ) -> Result<Option<&Value>> {
        let Some(resource) = &witness.metadata.resource else {
            return Ok(None);
        };
        let identity = &witness.metadata.source;
        let case = &identity.case_id;
        let index = match self.cases.entry(case.clone()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let path = cases
                    .dependencies_path(case)
                    .map(Path::to_owned)
                    .unwrap_or_else(|| scoped::case_path(directory));
                let limit = CASE_CACHE_LIMIT.min(SOURCE_CACHE_LIMIT - self.retained);
                let index = CaseSources::read(&path, directory, case, &self.wanted, limit)?;
                self.retained += index.retained;
                if index.limited {
                    drafts.limit("source_inventory_cache");
                }
                entry.insert(index)
            }
        };
        Ok(index.find(
            identity,
            resource.protocol,
            witness.metadata.surface,
            &witness.source_sha256,
        ))
    }
}

struct CaseSources {
    directory: PathBuf,
    events: BTreeMap<SourceIdentity, Vec<Event>>,
    retained: u64,
    limited: bool,
}

impl CaseSources {
    fn read(
        path: &Path,
        directory: &Path,
        case: &str,
        wanted: &BTreeSet<SourceIdentity>,
        limit: u64,
    ) -> Result<Self> {
        let mut stream = RecordStream::open(path)?;
        let mut index = Self {
            directory: directory.to_owned(),
            events: BTreeMap::new(),
            retained: 0,
            limited: false,
        };
        while let Some((_, bytes, event)) = stream.next_value()? {
            // Still exhaust a limited stream to check its scope and final file stamps.
            if index.limited {
                continue;
            }
            let Some(value) = event else { continue };
            let Some(identity) = dependency::source_identity(case, &value) else {
                continue;
            };
            if !wanted.contains(&identity) {
                continue;
            }
            let Some(protocol) = dependency::protocol(&value) else {
                continue;
            };
            let size = bytes.len() as u64;
            if size > limit - index.retained {
                index.limited = true;
                continue;
            }
            index.retained += size;
            index.events.entry(identity).or_default().push(Event {
                protocol,
                value,
                request: OnceCell::new(),
                response: OnceCell::new(),
            });
        }
        Ok(index)
    }

    fn find(
        &self,
        identity: &SourceIdentity,
        protocol: Protocol,
        surface: Surface,
        sha256: &str,
    ) -> Option<&Value> {
        self.events.get(identity)?.iter().find_map(|event| {
            (protocol == event.protocol && event.digest(surface, &self.directory) == Some(sha256))
                .then_some(&event.value)
        })
    }
}

struct Event {
    protocol: Protocol,
    value: Value,
    request: OnceCell<Option<String>>,
    response: OnceCell<Option<String>>,
}

impl Event {
    fn digest(&self, surface: Surface, directory: &Path) -> Option<&str> {
        let cache = match surface.dependency_side().ok()? {
            MessageSide::Request => &self.request,
            MessageSide::Response => &self.response,
        };
        cache
            .get_or_init(|| {
                dependency::source_witness(surface, &self.value, directory)
                    .ok()
                    .map(|bytes| digest(&bytes))
            })
            .as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    fn query(sequence: u64, sql: &str) -> Value {
        json!({
            "event_type":"mysql_exchange",
            "connection_id":"ffffffff-ffff-4fff-afff-ffffffffffff",
            "query_sequence":sequence,
            "command":"COM_QUERY","sql":sql,"target_host":"db.test","target_port":3306,
            "response":{"status":"ok"}
        })
    }

    #[test]
    fn page_limits_only_retained_rows_and_checks_duplicate_identities_in_recording_order()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("dependencies.jsonl");
        let other = query(1, &"x".repeat(4096));
        let a = query(2, "SELECT 1");
        let b = query(2, "SELECT 2");
        let mut same_payload = b.clone();
        same_payload["extra"] = json!("later occurrence");
        fs::write(&path, format!("{other}\n{a}\n{b}\n{same_payload}\n"))?;
        let id = dependency::source_identity("case", &a).unwrap();
        let wanted = BTreeSet::from([id.clone()]);
        let index = CaseSources::read(&path, dir.path(), "case", &wanted, 2048)?;
        assert!(!index.limited && index.retained < 2048);
        assert_eq!(index.events.len(), 1);
        let rows = &index.events[&id];
        assert_eq!(rows.len(), 3);
        let request = Surface::DependencyRequest;
        let response = Surface::DependencyResponse;
        let fingerprint = |surface| -> Result<_> {
            Ok(digest(&dependency::source_witness(
                surface,
                &b,
                dir.path(),
            )?))
        };
        let sha = fingerprint(request)?;
        assert_eq!(index.find(&id, Protocol::Redis, request, &sha), None);
        assert!(rows[0].request.get().is_none());
        for _ in 0..2 {
            assert_eq!(index.find(&id, Protocol::Mysql, request, &sha), Some(&b));
        }
        assert!(rows[0].request.get().is_some() && rows[1].request.get().is_some());
        assert!(rows[2].request.get().is_none() && rows[1].response.get().is_none());
        assert_eq!(
            index.find(&id, Protocol::Mysql, response, &fingerprint(response)?),
            Some(&b)
        );
        assert_eq!(index.find(&id, Protocol::Mysql, response, &sha), None);
        let other_case = CaseSources::read(&path, dir.path(), "another", &wanted, 2048)?;
        assert!(other_case.events.is_empty());
        Ok(())
    }

    #[test]
    fn exhausted_budget_never_skips_validation_or_promotes_a_later_duplicate() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("dependencies.jsonl");
        let large = query(2, &"x".repeat(4096));
        let small = query(2, "SELECT 1");
        let wanted = BTreeSet::from([dependency::source_identity("case", &small).unwrap()]);
        fs::write(&path, format!("{large}\n{small}\n"))?;
        let index = CaseSources::read(&path, dir.path(), "case", &wanted, 2048)?;
        assert!(index.limited && index.events.is_empty());
        fs::write(&path, format!("{large}\ninvalid json\n"))?;
        assert!(CaseSources::read(&path, dir.path(), "case", &wanted, 2048).is_err());
        Ok(())
    }
}
