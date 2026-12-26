//! Bind runtime signing rules to the primary driver without a client dependency.
use super::RequestRuleRuntime;
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde_json::Value;
use traffic_engine_replay::input_rules::{AppliedRules, RequestTransform};

impl RequestTransform for RequestRuleRuntime {
    fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.signed_timestamps.is_empty()
    }

    fn transform(
        &self,
        request: &mut Value,
        sent_at: DateTime<Utc>,
        track_identities: bool,
    ) -> Result<AppliedRules> {
        let source = (track_identities && !self.rules.is_empty()).then(|| request.clone());
        let observations = self.apply(request, sent_at)?;
        let register_derived_input = match source {
            Some(source) => !self.derived_identity_pairs(&source, request)?.is_empty(),
            None => false,
        };
        Ok(AppliedRules {
            observations,
            register_derived_input,
        })
    }
}
