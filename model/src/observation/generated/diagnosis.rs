//! Bounded Replay failure evidence. This schema has no field for the Source
//! value, Target candidate, selector, digest or regular expression.
use super::Format;
use crate::observation::RequestScope;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    UnboundTask,
    MissingSite,
    ExtraDraw,
    WrongFormat,
    InvalidCandidate,
    Unconsumed,
    DeliveryFailed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Failure {
    pub kind: Problem,
    pub focus: Site,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_task_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_format: Option<Format>,
    pub total_pending: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_sites: Vec<Site>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted_sites: usize,
}

impl Failure {
    /// Only exit proves that a neighbouring stream also missed a draw.
    pub fn affected_sites(&self) -> impl Iterator<Item = &Site> {
        std::iter::once(&self.focus).chain(
            self.other_sites
                .iter()
                .filter(|_| self.kind == Problem::Unconsumed),
        )
    }
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub scope: RequestScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case_request_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_task_id: Option<Uuid>,
    pub site: String,
    pub consumed: usize,
    pub remaining: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_observation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_observation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_evidence_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_evidence_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_format: Option<Format>,
}
