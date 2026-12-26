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
        request: &Value,
        sent_at: DateTime<Utc>,
        track_identities: bool,
    ) -> Result<AppliedRules> {
        let selected = self.select(request);
        if selected.rules.is_empty() && selected.signed_timestamps.is_empty() {
            return Ok(AppliedRules::default());
        }
        let mut transformed = request.clone();
        let observations = selected.apply(&mut transformed, sent_at)?;
        let register_derived_input = track_identities
            && !selected.rules.is_empty()
            && !selected.identity_pairs(request, &transformed)?.is_empty();
        Ok(AppliedRules {
            transformed: Some(transformed),
            observations,
            register_derived_input,
        })
    }
}
