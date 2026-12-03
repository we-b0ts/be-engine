//! Preserve evaluated rule counts in an atomic value-contract decision.
use super::{Decision, RequestContracts};

impl RequestContracts {
    pub fn observe_value_slot_applicable(&self, ids: impl IntoIterator<Item = String>) {
        self.state
            .lock()
            .expect("request contracts")
            .applicable
            .extend(ids);
    }
}

impl Decision {
    #[allow(dead_code)]
    /// A diagnostic hypothesis has no authority to select a native state owner.
    pub fn is_provisional(&self) -> bool {
        !self.pre_matches.is_empty()
    }

    pub fn from_value_comparison(comparison: crate::value_contract::json::Comparison) -> Self {
        Self {
            pre_matches: comparison.pre_matches,
            ids: comparison.evaluated.into_iter().collect(),
            unified_time_validations: comparison.time_validations,
            inferences: comparison.inferences,
            ..Default::default()
        }
    }
}

impl From<crate::replay::policy::values::ValueDecision> for Decision {
    fn from(value: crate::replay::policy::values::ValueDecision) -> Self {
        let mut decision = Self::from_value_comparison(value.comparison);
        decision.identity = value.identity;
        decision
    }
}
