//! Frozen Case ownership overrides for one sealed Session.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use traffic_model::observation::RequestScope;
use uuid::Uuid;

pub const FROZEN_FILE: &str = "replay-dependency-ownership.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnershipOverrides {
    pub recording_id: String,
    pub recording_epoch: Uuid,
    pub dependencies: BTreeMap<u64, CaseOwner>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_anchors: Vec<TaskAnchor>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseOwner {
    pub case_request_seq: u64,
    pub case_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<Uuid>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskAnchor {
    pub sequence: u64,
    pub scope: RequestScope,
    pub source_task_id: Uuid,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub uri: String,
    pub fields: Vec<String>,
    pub fingerprint: [u8; 32],
}

impl TaskAnchor {
    pub fn fingerprint(fields: &[String], body: &[u8]) -> anyhow::Result<[u8; 32]> {
        use anyhow::{Context, ensure};
        use sha2::{Digest, Sha256};
        ensure!(
            body.len() <= 64 * 1024,
            "task identity request body exceeds 64 KiB"
        );
        let body: serde_json::Value = serde_json::from_slice(body)?;
        let values: Vec<_> = fields
            .iter()
            .map(|field| {
                body.pointer(field)
                    .filter(|value| value.is_string() || value.is_number() || value.is_boolean())
                    .with_context(|| {
                        format!("task identity field {field} is missing or not scalar")
                    })
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Sha256::digest(serde_json::to_vec(&values)?).into())
    }
}
