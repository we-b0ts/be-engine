//! Phase-independent value services supplied by the execution owner.
use crate::{RuleBinding, identity::IdentityDelivery};
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::{borrow::Cow, sync::Arc};
use traffic_contract::{
    compare::{AnchorClocks, Comparison},
    identity::{IdentityDecision, IdentityPair},
};
use traffic_protocol::{
    ProtocolId,
    connection::Endpoint,
    message::{ProjectedMessage, ProtocolMessage},
};

pub struct ValueDecision {
    pub comparison: Comparison,
    pub identity: Option<IdentityDecision>,
}

/// Compare native values left unequal by the exact and explicit comparison paths.
/// An adapter removes only the remaining locations for which it proves equivalence.
pub trait NativeRequestFallback: Send + Sync {
    fn compare(
        &self,
        source: &ProjectedMessage,
        target: &ProjectedMessage,
        unmatched: &mut Vec<&str>,
        clocks: AnchorClocks,
    ) -> Comparison;
}

pub trait ValueRuleHost: std::fmt::Debug + Send + Sync {
    fn metadata(&self) -> &(dyn traffic_contract::compare::RuleMetadata + 'static);

    /// Read already committed identities without proposing new pairs.
    fn session_references(&self) -> Option<traffic_contract::identity::SessionReferences> {
        None
    }

    fn configure_session_identities(&self, _scope: &str, _dependency_count: usize) -> Result<()> {
        Ok(())
    }

    fn translate_document(
        &self,
        _scope: &str,
        _source: &Value,
        _delivered: &mut Value,
        _clocks: AnchorClocks,
    ) -> Result<()> {
        Ok(())
    }
    /// Native delivery can keep Source JSON borrowed until a field is edited.
    /// Hosts that supply the mutable document callback keep that behavior.
    fn translate_delivery_document(
        &self,
        scope: &str,
        source: &Value,
        delivered: &mut Cow<'_, Value>,
        clocks: AnchorClocks,
    ) -> Result<()> {
        self.translate_document(scope, source, delivered.to_mut(), clocks)
    }
    fn document_policy(&self, _clocks: AnchorClocks) -> Option<Arc<dyn crate::DocumentPolicy>> {
        None
    }
    fn managed_http_request_document_policy(
        &self,
        clocks: AnchorClocks,
    ) -> Option<Arc<dyn crate::DocumentPolicy>> {
        self.document_policy(clocks)
    }
    fn native_request_document_policy(
        &self,
        _protocol: &str,
        _request: Option<&dyn ProtocolMessage>,
        clocks: AnchorClocks,
    ) -> Option<Arc<dyn crate::DocumentPolicy>> {
        self.document_policy(clocks)
    }
    /// Bind an exact, protocol-owned request shape with strict comparison of
    /// its remaining values. Other requests use the normal policy bindings.
    fn native_request_bindings(
        &self,
        _exchange: &traffic_protocol::connection::RecordedExchange,
    ) -> Result<Option<Vec<RuleBinding>>> {
        Ok(None)
    }
    /// Add selected physical bindings alongside the usual document comparison.
    fn additional_request_bindings(
        &self,
        _source: &dyn ProtocolMessage,
    ) -> Result<Vec<RuleBinding>> {
        Ok(Vec::new())
    }
    /// Add reviewed bindings selected using the recorded dependency endpoint.
    fn reviewed_http_query_bindings(
        &self,
        _exchange: &traffic_protocol::connection::RecordedExchange,
    ) -> Result<Vec<RuleBinding>> {
        Ok(Vec::new())
    }
    /// Physical response fields with declared identity or time rules for delivery.
    fn response_field_bindings(
        &self,
        _source: &dyn ProtocolMessage,
        _clock: Option<DateTime<Utc>>,
    ) -> Result<Vec<RuleBinding>> {
        Ok(Vec::new())
    }
    fn native_request_auth(&self) -> Option<crate::auth::Matcher> {
        None
    }
    /// Optional unique column tuple for physical row readback.
    fn storage_row_key(&self, _protocol: ProtocolId, _table: &str) -> Option<&[String]> {
        None
    }
    /// Declared key count for an audited Redis script identified by SHA-1.
    fn redis_script_key_count(&self, _sha: &str) -> Option<usize> {
        None
    }
    /// A recorded Redis key whose positive relative TTL may vary in Replay.
    fn redis_dynamic_ttl(&self, _source_key: &[u8]) -> bool {
        false
    }
    fn native_request_projection(
        &self,
        _protocol: ProtocolId,
        _endpoint: &Endpoint,
        request: Arc<dyn ProtocolMessage>,
        _source: Option<&Value>,
    ) -> Result<Arc<dyn ProtocolMessage>> {
        Ok(request)
    }
    /// Conservative capability check before any Source messages are prepared.
    fn may_bind_native_documents(&self) -> bool {
        true
    }
    /// Opt in only when no implicit document policy or protocol field rule
    /// can inspect a dependency response. The caller still checks explicit
    /// bindings, live storage and protocol-owned edits.
    fn can_skip_response_rules(&self, _protocol: &str) -> bool {
        false
    }
    /// Opt in when Source validation is independent of live Target state and
    /// publication of a Source comparison needs only the evaluated rule IDs.
    fn prefetch_source_response(&self) -> bool {
        false
    }
    /// Committed identity revision for speculative delivery in this Session.
    /// The consumer rechecks it before using the prepared result.
    fn prefetch_delivery_revision(&self, _scope: &str) -> Option<u64> {
        None
    }
    /// Recheck identity bindings from a delivery validated by this Session owner.
    /// Returning true permits reuse but does not commit the proposal.
    fn prefetched_identity_is_current(&self, _proposed: &IdentityDecision) -> bool {
        false
    }
    /// Batch reuse permits an already committed Session pair as well as an
    /// empty decision. Committing these decisions adds no correspondences.
    fn prefetched_identity_is_committed(&self, proposed: &IdentityDecision) -> bool {
        proposed.is_empty()
    }
    fn observe_source_comparison(&self, _comparison: &Comparison) {}
    fn begin_case(&self, case: &str);
    fn clear_case_values(&self, case: &str);
    fn case_flags(&self, _case: &str) -> std::collections::BTreeMap<String, Value> {
        Default::default()
    }
    fn control_is_read_only(&self, _command: &str) -> bool {
        false
    }
    fn control(
        &self,
        _case: Option<&str>,
        _command: &str,
        _parameters: &std::collections::BTreeMap<String, traffic_value::Value>,
    ) -> Result<Option<Value>> {
        Ok(None)
    }
    fn preview_identity_pairs(
        &self,
        scope: &str,
        pairs: &[IdentityPair],
        case_owned: bool,
    ) -> Result<IdentityDecision>;
    fn preview_inferred_request_identities(
        &self,
        scope: &str,
        pairs: &[IdentityPair],
    ) -> Result<IdentityDecision> {
        self.preview_identity_pairs(scope, pairs, false)
    }
    fn inferred_request_mapping_cost(&self, scope: &str, pairs: &[IdentityPair]) -> Result<usize> {
        self.preview_inferred_request_identities(scope, pairs)?;
        Ok(pairs
            .iter()
            .filter(|pair| pair.source != pair.target)
            .count())
    }
    fn rank_inferred_request_identities(
        &self,
        scope: &str,
        pairs: &[IdentityPair],
    ) -> Result<(IdentityDecision, usize)> {
        let decision = self.preview_inferred_request_identities(scope, pairs)?;
        Ok((decision, self.inferred_request_mapping_cost(scope, pairs)?))
    }
    fn identity_deliveries(
        &self,
        scope: &str,
        selected: &[IdentityDelivery<'_>],
    ) -> Result<(Vec<Value>, IdentityDecision)>;
    fn commit_comparison(&self, comparison: Comparison, identity: IdentityDecision) -> Result<()>;
    fn contract_clocks(
        &self,
        case: Option<&str>,
        source_dependency: Option<DateTime<Utc>>,
        target_dependency: Option<DateTime<Utc>>,
        source_delivery: Option<DateTime<Utc>>,
        target_delivery: Option<DateTime<Utc>>,
    ) -> AnchorClocks;
}
