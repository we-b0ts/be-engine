//! Compose installed comparison policies for unselected decoded values.
use traffic_contract::compare::{AnchorClocks, Comparison, LeafObservations, RuleMetadata};

use crate::{
    auth::{Carrier, Matcher, authentication_candidate, presigned_url_candidate},
    fields::TimePolicy,
    formats::FormatHost,
};

pub struct Metadata<'a> {
    base: &'a dyn RuleMetadata,
    matcher: Option<Matcher>,
    positional_identities: bool,
    opaque_response_values: bool,
    preserve_empty_string_presence: bool,
    time_precision_tolerance: bool,
    time: Option<&'a TimePolicy>,
}

impl<'a> Metadata<'a> {
    pub fn new(base: &'a dyn RuleMetadata, matcher: Option<Matcher>) -> Self {
        Self {
            base,
            matcher,
            positional_identities: false,
            opaque_response_values: false,
            preserve_empty_string_presence: false,
            time_precision_tolerance: false,
            time: None,
        }
    }

    pub fn for_plan(base: &'a dyn RuleMetadata, plan: &'a dyn FormatHost) -> Self {
        let positional_identities = plan.infers_positional_identities();
        Self {
            base,
            matcher: plan
                .auth_matcher()
                .or_else(|| positional_identities.then(Matcher::default)),
            positional_identities,
            opaque_response_values: plan.uses_opaque_response_values(),
            preserve_empty_string_presence: false,
            time_precision_tolerance: false,
            time: Some(plan.time()),
        }
    }

    pub fn with_positional_identities(mut self, enabled: bool) -> Self {
        self.positional_identities = enabled;
        self
    }

    pub fn with_empty_string_presence(mut self, enabled: bool) -> Self {
        self.preserve_empty_string_presence = enabled;
        self
    }

    pub fn with_time_precision_tolerance(mut self, enabled: bool) -> Self {
        self.time_precision_tolerance = enabled;
        self
    }

    pub fn rules(&self) -> &dyn RuleMetadata {
        if self.matcher.is_some()
            || self.positional_identities
            || self.preserve_empty_string_presence
            || self.time_precision_tolerance
        {
            self
        } else {
            self.base
        }
    }
}

impl RuleMetadata for Metadata<'_> {
    fn policies(&self) -> &traffic_policy::PolicyRegistry {
        self.base.policies()
    }
    fn permits_scalar_composition(&self, rule: &str) -> bool {
        self.base.permits_scalar_composition(rule)
    }
    fn accepts_exact_time(&self, rule: &str) -> bool {
        self.base.accepts_exact_time(rule)
    }
    fn uses_time_precision_tolerance(&self) -> bool {
        self.time_precision_tolerance || self.base.uses_time_precision_tolerance()
    }
    fn infers_positional_identities(&self) -> bool {
        self.positional_identities
    }
    fn preserves_empty_string_presence(&self) -> bool {
        self.opaque_response_values
            || self.preserve_empty_string_presence
            || self.base.preserves_empty_string_presence()
    }
    fn requires_unselected_text_authentication(&self, value: &str) -> bool {
        if self.opaque_response_values {
            return presigned_url_candidate(value);
        }
        authentication_candidate(value, self.matcher.as_ref())
    }

    fn compare_unselected_text(
        &self,
        source: &str,
        target: &str,
        clocks: AnchorClocks,
    ) -> Option<(&'static str, LeafObservations)> {
        self.matcher
            .as_ref()?
            .compare_with_rule(source, target, Carrier::Value, clocks)
    }

    fn compare_unselected_text_members(
        &self,
        source: &str,
        target: &str,
        clocks: AnchorClocks,
        remaining: &mut usize,
    ) -> Option<(&'static str, Comparison)> {
        let members = Self {
            base: self.base,
            positional_identities: self.positional_identities,
            opaque_response_values: self.opaque_response_values,
            preserve_empty_string_presence: true,
            time_precision_tolerance: self.time_precision_tolerance,
            matcher: None,
            time: None,
        };
        crate::formats::url::compare_unselected(
            source, target, self.time?, &members, clocks, remaining,
        )
    }
}
