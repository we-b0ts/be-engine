//! Frozen Case ownership overrides for one sealed Session.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use traffic_model::observation::task::NamedTask;
use uuid::Uuid;

pub const FROZEN_FILE: &str = "replay-dependency-ownership.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnershipOverrides {
    pub recording_id: String,
    pub recording_epoch: Uuid,
    pub dependencies: BTreeMap<u64, CaseOwner>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_paths: Vec<NamedTask>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub task_ownership: BTreeMap<Uuid, CaseOwner>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseOwner {
    pub case_request_seq: u64,
    pub case_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<Uuid>,
}
