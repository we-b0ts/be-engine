//! Application composition of content implementations and the Replay rule port.
use anyhow::Result;
use traffic_contract::compare::{AnchorClocks, Comparison, RuleMetadata};
/// Registries installed by the shared runtime composition.
pub use traffic_extensions::{codecs, policies};
use traffic_policy_value::{PreparedMessage, RuleBinding};
use traffic_protocol::message::{ProjectedMessage, ProtocolMessage};
use traffic_replay::rules::RuleRuntime;

pub struct ValueRules;

#[allow(dead_code)]
pub fn policy_locations(
    policy: &str,
    source: &serde_json::Value,
    target: &serde_json::Value,
    include_root: bool,
) -> Vec<String> {
    (|| {
        let policy = traffic_extensions::policies().prepare(policy, &traffic_value::Value::Null)?;
        traffic_policy_value::diagnosis::discover(
            &policy,
            &serde_json::from_value(source.clone())?,
            &serde_json::from_value(target.clone())?,
            include_root,
        )
    })()
    .unwrap_or_default()
}

#[allow(dead_code)]
pub fn normalize_policy_locations(
    policy: &str,
    source: &mut serde_json::Value,
    target: &mut serde_json::Value,
    pattern: &str,
) -> bool {
    (|| -> Result<bool> {
        let policy = traffic_extensions::policies().prepare(policy, &traffic_value::Value::Null)?;
        let mut left = serde_json::from_value(source.clone())?;
        let mut right = serde_json::from_value(target.clone())?;
        let matches =
            traffic_policy_value::diagnosis::normalize(&policy, &mut left, &mut right, pattern)?;
        *source = serde_json::to_value(left)?;
        *target = serde_json::to_value(right)?;
        Ok(matches)
    })()
    .unwrap_or(false)
}

pub fn strict_values() -> std::sync::Arc<dyn crate::replay::policy::ValueRuleHost> {
    std::sync::Arc::new(crate::value_contract::state::ValueState::default())
}

impl RuleRuntime for ValueRules {
    type Bindings = Vec<RuleBinding>;
    type Delivery = std::collections::BTreeSet<String>;
    type Context = AnchorClocks;
    type Metadata = dyn RuleMetadata;
    type Comparison = Comparison;
    type Prepared = PreparedMessage;

    fn prepare(
        message: &dyn ProtocolMessage,
        bindings: &Vec<RuleBinding>,
    ) -> Result<PreparedMessage> {
        prepare_message(message, bindings)
    }
    fn structure(prepared: &PreparedMessage) -> &serde_json::Value {
        prepared.structure()
    }
    fn projection(prepared: &PreparedMessage) -> Option<&ProjectedMessage> {
        Some(prepared.projection())
    }
    fn excludes_cache_key(prepared: &PreparedMessage, key: &[u8]) -> bool {
        prepared.excludes_cache_key(key)
    }
    fn indexed_structure(prepared: &PreparedMessage) -> &serde_json::Value {
        prepared.indexed_structure()
    }
    fn deferred_lookup_structure(structure: &serde_json::Value) -> Option<serde_json::Value> {
        traffic_protocol_http::message::managed_request_candidate_structure(structure)
    }
    fn allows_deferred_structure(prepared: &PreparedMessage, actual: &serde_json::Value) -> bool {
        prepared.allows_deferred_structure(actual)
    }
    fn allows_deferred_alternative(
        prepared: &PreparedMessage,
        source: &ProjectedMessage,
        actual: &ProjectedMessage,
    ) -> bool {
        prepared.allows_deferred_alternative(source, actual)
    }
    fn compare(
        prepared: &PreparedMessage,
        actual: &dyn ProtocolMessage,
        context: AnchorClocks,
        metadata: &Self::Metadata,
    ) -> Result<Comparison> {
        prepared.compare(actual, context, metadata)
    }
    fn compare_projected(
        prepared: &PreparedMessage,
        _actual: &dyn ProtocolMessage,
        projection: &ProjectedMessage,
        context: AnchorClocks,
        metadata: &Self::Metadata,
    ) -> Result<Comparison> {
        Ok(prepared.compare_projected(projection, context, metadata))
    }
    fn passed(comparison: &Comparison) -> bool {
        comparison.passed()
    }
    fn has_deferred_findings(prepared: &PreparedMessage, comparison: &Comparison) -> bool {
        Self::has_deferred_request_headers(comparison)
            || prepared.uses_deferred_request_matching()
                && comparison.inferences.used_ordinary_value_inference()
    }
    fn has_deferred_request_headers(comparison: &Comparison) -> bool {
        !comparison.deferred_http_request_headers.is_empty()
    }
    fn inferred_identity_count(comparison: &Comparison) -> usize {
        comparison.inferences.inferred_identity_count()
    }
}

pub fn prepare_message(
    message: &dyn ProtocolMessage,
    bindings: &[RuleBinding],
) -> Result<PreparedMessage> {
    PreparedMessage::compile(message, bindings, traffic_extensions::codecs())
}

pub fn prepare_message_with_policy(
    message: &dyn ProtocolMessage,
    bindings: &[RuleBinding],
    policy: Option<std::sync::Arc<dyn traffic_policy_value::DocumentPolicy>>,
) -> Result<PreparedMessage> {
    PreparedMessage::compile_with_policy(message, bindings, policy, traffic_extensions::codecs())
}

pub use traffic_policy_value::diagnosis::analysis::{
    analyze_context, analyze_source, analyze_values,
};
