//! Frozen Case ownership overrides for one sealed Session.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use traffic_model::observation::task::NamedTask;
use uuid::Uuid;

pub mod missing_http;

pub const FROZEN_FILE: &str = "replay-dependency-ownership.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnershipOverrides {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub generated_sites: Vec<GeneratedSite>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub restored_mysql: BTreeMap<u64, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_http_exchanges: Vec<missing_http::Exchange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub generated_inputs: Vec<GeneratedEvidence>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub generated_cases: BTreeMap<u64, Uuid>,
    pub recording_id: String,
    pub recording_epoch: Uuid,
    pub dependencies: BTreeMap<u64, CaseOwner>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_paths: Vec<NamedTask>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inherited_tasks: Vec<InheritedTask>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub task_ownership: BTreeMap<Uuid, CaseOwner>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseOwner {
    pub case_request_seq: u64,
    pub case_id: Uuid,
}

/// The nearest named ancestor for a child with no task path in its own scope.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InheritedTask {
    pub scope: traffic_model::observation::RequestScope,
    pub task_id: Uuid,
    pub owner: Uuid,
}

/// Non-secret samples may be inline. Keep credentials in protected evidence.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratedEvidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_request_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_task_id: Option<Uuid>,
    pub evidence_seq: u64,
    /// Insert a missing draw before an existing Source observation on this stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_observation: Option<u64>,
    /// Append missing draws only if this is the final recorded observation on this stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_last_observation: Option<u64>,
    pub site: String,
    /// Total consecutive reads represented by one timestamp, including the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat: Option<std::num::NonZeroU8>,
    pub source: EvidenceSource,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EvidenceSource {
    Literal {
        input: traffic_model::observation::generated::Input,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        constraint: Option<traffic_model::observation::generated::Constraint>,
    },
    RedisArgument {
        index: usize,
        pointer: String,
        pattern: String,
    },
    HttpRequest(HttpReference),
    MysqlLiteral {
        sha256: String,
        pattern: String,
    },
    ResponsePart {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        extract: Option<String>,
        pointer: String,
        pattern: String,
    },
}

/// A protected generated string embedded in a dependency request JSON field.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpReference {
    pub sha256: String,
    pub pointer: String,
    pub encoding: FieldEncoding,
    pub extract: String,
    pub pattern: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldEncoding {
    Base64,
    Text,
}

/// Split an old generated stream without replacing a sample or its owner.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratedSite {
    pub observation: u64,
    pub source_site: String,
    pub target_site: String,
}
