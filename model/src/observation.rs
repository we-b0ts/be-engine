//! Correlation supplied by an instrumented application at a dependency boundary.
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub mod generated;
pub mod local_cache;
pub mod scheduler;
pub mod source;
pub mod task;
pub mod timer;

/// Managed record/replay ingress sets this header after taking the HTTP snapshot.
pub const CASE_ID_HEADER: &str = "x-traffic-e2e-case-id";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestObservation {
    pub scope: RequestScope,
    pub task_id: Uuid,
    pub operation_id: Uuid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RequestScope {
    Case { case_id: Uuid },
    Process,
}
