//! Project sealed LocalCache observations into per-key operation queues.

use std::collections::{HashMap, VecDeque};

use anyhow::{Result, ensure};
use traffic_model::observation::{
    RequestScope,
    local_cache::{CacheOperation, LocalCacheEvent},
};
use uuid::Uuid;

#[derive(Debug, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    pub(super) name: String,
    pub(super) digest: String,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ExpectedOperation {
    pub(super) sequence: u64,
    pub(super) case_id: Option<Uuid>,
    pub(super) operation: CacheOperation,
}

pub(crate) type Plan = HashMap<CacheKey, VecDeque<ExpectedOperation>>;

#[derive(Default)]
pub(crate) struct CachePlan {
    pub(crate) plan: Plan,
    instances: HashMap<String, Uuid>,
}

impl CachePlan {
    pub(crate) fn push(
        &mut self,
        sequence: u64,
        scope: RequestScope,
        cache: LocalCacheEvent,
    ) -> Result<()> {
        cache.validate()?;
        let instance = self
            .instances
            .entry(cache.name.clone())
            .or_insert(cache.instance_id);
        ensure!(
            *instance == cache.instance_id,
            "LocalCache {} has multiple Source instances in this recording",
            cache.name
        );
        let case_id = match scope {
            RequestScope::Case { case_id } => Some(case_id),
            RequestScope::Process => None,
        };
        self.plan
            .entry(CacheKey {
                name: cache.name,
                digest: cache.key_sha256,
            })
            .or_default()
            .push_back(ExpectedOperation {
                sequence,
                case_id,
                operation: cache.operation,
            });
        Ok(())
    }
}

/// An omitted operation on a key with no native observations.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MissingOperation {
    pub(crate) case_request_seq: u64,
    pub(crate) evidence_seq: u64,
    name: String,
    key_sha256: String,
    operation: CacheOperation,
}

pub(crate) fn supplement(
    plan: &mut Plan,
    rows: Vec<MissingOperation>,
    ids: &std::collections::BTreeMap<u64, Uuid>,
    assigned: &std::collections::BTreeMap<u64, std::collections::BTreeSet<u64>>,
) -> Result<()> {
    let mut additions = CachePlan::default();
    let instance_id = Uuid::new_v4();
    let mut seen = std::collections::HashSet::new();
    for row in rows {
        ensure!(
            assigned
                .get(&row.case_request_seq)
                .is_some_and(|seqs| seqs.contains(&row.evidence_seq)),
            "cache evidence {} outside Case {}",
            row.evidence_seq,
            row.case_request_seq
        );
        ensure!(
            seen.insert(row.evidence_seq),
            "duplicate cache evidence {}",
            row.evidence_seq
        );
        let case_id = *ids
            .get(&row.case_request_seq)
            .ok_or_else(|| anyhow::anyhow!("unknown cache Case"))?;
        additions.push(
            row.evidence_seq,
            RequestScope::Case { case_id },
            LocalCacheEvent {
                name: row.name,
                key_sha256: row.key_sha256,
                instance_id,
                operation: row.operation,
            },
        )?;
    }
    ensure!(
        additions.plan.keys().all(|k| !plan.contains_key(k)),
        "cannot override recorded LocalCache operations"
    );
    plan.extend(additions.plan);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supplements_only_missing_keys_with_case_evidence() -> Result<()> {
        let rows = || {
            vec![MissingOperation {
                case_request_seq: 1,
                evidence_seq: 2,
                name: "test.cache".into(),
                key_sha256: "a".repeat(64),
                operation: CacheOperation::Miss {
                    joined_inflight: false,
                },
            }]
        };
        let id = Uuid::new_v4();
        let ids = [(1, id)].into();
        let assigned = [(1, [2].into())].into();
        let mut plan = Plan::new();
        assert!(supplement(&mut plan, rows(), &ids, &Default::default()).is_err());
        supplement(&mut plan, rows(), &ids, &assigned)?;
        assert_eq!(plan.values().next().unwrap()[0].case_id, Some(id));
        assert!(supplement(&mut plan, rows(), &ids, &assigned).is_err());
        Ok(())
    }
}
