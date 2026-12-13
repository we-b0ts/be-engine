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
