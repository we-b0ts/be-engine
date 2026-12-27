//! Per-input policy boundary shared by the Target driver and verification.
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestRuleObservation {
    pub rule_id: String,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset_seconds: Option<i64>,
}

#[derive(Default)]
pub struct AppliedRules {
    /// Absent when no transform applies. Dispatch can borrow the Source view.
    pub transformed: Option<Value>,
    pub observations: Vec<RequestRuleObservation>,
    pub register_derived_input: bool,
}

/// Transform one decrypted request at its send clock. Implementations determine
/// which Source identities need registration before Target exposure.
pub trait RequestTransform: Send + Sync {
    fn is_empty(&self) -> bool;
    fn transform(
        &self,
        request: &Value,
        sent_at: DateTime<Utc>,
        track_identities: bool,
    ) -> Result<AppliedRules>;
}
