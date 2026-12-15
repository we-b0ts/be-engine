//! Application binding of shared request, clock and value-rule capabilities.
use super::*;
use crate::replay::policy::RequestRuleRuntime;
use crate::replay::policy::ValueRuleHost;
use crate::value_contract::response_delivery::IdentityDeliveryHost;
use std::borrow::Cow;
use traffic_contract::{
    compare::{AnchorClocks, Comparison},
    identity::{IdentityDecision, IdentityPair},
    time::ClockPair,
};
use traffic_policy_value::identity::IdentityDelivery;
use traffic_protocol::{
    ProtocolId,
    connection::{Endpoint, NativeFuture},
    message::ProtocolMessage,
};

mod document_policy;
#[cfg(test)]
mod mysql_identity_tests;
#[cfg(test)]
mod mysql_response_time_tests;
mod redis_eval_time;
mod redis_key_identity;
mod response_constraints;
mod response_identities;
mod reviewed_requests;

impl IdentityDeliveryHost for RequestContracts {
    fn translate_identity_plan(
        &self,
        case: &str,
        source: &Value,
        delivered: &mut Value,
        global: &crate::policy::CompiledJsonPolicy,
    ) -> Result<(IdentityDecision, Vec<String>)> {
        Self::translate_identity_plan(self, case, source, delivered, global)
    }
}

impl ValueRuleHost for RequestContracts {
    fn control_is_read_only(&self, command: &str) -> bool {
        self.values.control_is_read_only(command)
    }
    fn control(
        &self,
        case: Option<&str>,
        command: &str,
        parameters: &BTreeMap<String, traffic_value::Value>,
    ) -> Result<Option<Value>> {
        self.values.control(case, command, parameters)
    }
    fn metadata(&self) -> &(dyn traffic_contract::compare::RuleMetadata + 'static) {
        &crate::value_contract::json::PolicyMetadata
    }

    /// Read already committed identities without proposing new pairs.
    fn session_references(&self) -> Option<traffic_contract::identity::SessionReferences> {
        self.values.session_references()
    }

    fn configure_session_identities(&self, scope: &str, dependency_count: usize) -> Result<()> {
        self.values
            .configure_session_identities(scope, dependency_count)
    }

    fn observe_source_comparison(&self, comparison: &Comparison) {
        self.observe_value_slot_applicable(comparison.evaluated.iter().cloned());
    }

    fn prefetch_source_response(&self) -> bool {
        true
    }

    fn prefetch_delivery_revision(&self, scope: &str) -> Option<u64> {
        self.values.prefetch_delivery_revision(scope)
    }

    fn prefetched_identity_is_current(&self, proposed: &IdentityDecision) -> bool {
        self.values.prefetched_identity_is_current(proposed)
    }

    fn prefetched_identity_is_committed(&self, proposed: &IdentityDecision) -> bool {
        self.values.prefetched_identity_is_committed(proposed)
    }

    fn translate_document(
        &self,
        scope: &str,
        source: &Value,
        delivered: &mut Value,
        clocks: AnchorClocks,
    ) -> Result<()> {
        let mut document = Cow::Owned(std::mem::take(delivered));
        let result = self.translate_delivery_document(scope, source, &mut document, clocks);
        *delivered = document.into_owned();
        result
    }
    fn translate_delivery_document(
        &self,
        scope: &str,
        source: &Value,
        delivered: &mut Cow<'_, Value>,
        clocks: AnchorClocks,
    ) -> Result<()> {
        if let Some(global) = self.global_json() {
            crate::value_contract::global::translate_times_cow(source, delivered, global, clocks)?;
            self.translate_identity_plan_cow(scope, source, delivered, global)?;
        }
        Ok(())
    }
    fn document_policy(
        &self,
        clocks: AnchorClocks,
    ) -> Option<Arc<dyn traffic_policy_value::DocumentPolicy>> {
        self.global_json().map(|_| {
            Arc::new(document_policy::GlobalDocumentPolicy::new(
                self.clone(),
                clocks,
            )) as Arc<dyn traffic_policy_value::DocumentPolicy>
        })
    }
    fn managed_http_request_document_policy(
        &self,
        clocks: AnchorClocks,
    ) -> Option<Arc<dyn traffic_policy_value::DocumentPolicy>> {
        self.global_json().map(|_| {
            Arc::new(
                document_policy::GlobalDocumentPolicy::new(self.clone(), clocks).for_http_request(),
            ) as Arc<dyn traffic_policy_value::DocumentPolicy>
        })
    }
    fn native_request_document_policy(
        &self,
        protocol: &str,
        request: Option<&dyn ProtocolMessage>,
        clocks: AnchorClocks,
    ) -> Option<Arc<dyn traffic_policy_value::DocumentPolicy>> {
        self.global_json().map(|_| {
            let policy = document_policy::GlobalDocumentPolicy::new(self.clone(), clocks);
            let policy = if protocol == "mysql" {
                policy.for_mysql(
                    request
                        .and_then(|r| r.request_observation())
                        .filter(|o| {
                            matches!(o.scope, traffic_model::observation::RequestScope::Process)
                        })
                        .map(|o| o.task_id),
                    request
                        .and_then(|r| r.as_any())
                        .and_then(|r| {
                            r.downcast_ref::<traffic_protocol_mysql::message::RequestMessage>()
                        })
                        .and_then(|r| r.sql.as_deref()),
                )
            } else {
                policy
            };
            let policy = if protocol == "redis" {
                policy.with_sigv4_expiries(reviewed_requests::sigv4_expiries(
                    &self.reviewed_requests,
                    request,
                ))
            } else {
                policy
            };
            Arc::new(policy) as Arc<dyn traffic_policy_value::DocumentPolicy>
        })
    }
    fn native_request_bindings(
        &self,
        exchange: &traffic_protocol::connection::RecordedExchange,
    ) -> Result<Option<Vec<traffic_policy_value::RuleBinding>>> {
        if let Some(bindings) = reviewed_requests::bindings(&self.reviewed_requests, exchange)? {
            return Ok(Some(bindings));
        }
        match self.compiled.as_deref() {
            Some(policy) => redis_eval_time::bindings(policy, exchange),
            None => Ok(None),
        }
    }
    fn additional_request_bindings(
        &self,
        source: &dyn ProtocolMessage,
    ) -> Result<Vec<traffic_policy_value::RuleBinding>> {
        let Some(policy) = self.compiled.as_deref() else {
            return Ok(Vec::new());
        };
        if let Some(mysql) = policy.mysql.as_ref()
            && let Some(request) = source.as_any().and_then(|request| {
                request.downcast_ref::<traffic_protocol_mysql::message::RequestMessage>()
            })
            && mysql
                .tables
                .values()
                .any(|table| table.fields.values().any(|field| field.is_identity()))
        {
            return traffic_protocol_mysql::native::request_identity_bindings(
                request,
                self.metadata(),
                |origin| mysql.field(&origin.table, &origin.column),
            );
        }
        let mut bindings = redis_key_identity::bindings(policy, source)?;
        reviewed_requests::bind_hash_fields(&self.reviewed_requests, source, &mut bindings)?;
        Ok(bindings)
    }
    fn reviewed_http_query_bindings(
        &self,
        exchange: &traffic_protocol::connection::RecordedExchange,
    ) -> Result<Vec<traffic_policy_value::RuleBinding>> {
        reviewed_requests::http_query_bindings(&self.reviewed_requests, exchange)
    }
    fn response_field_bindings(
        &self,
        source: &dyn ProtocolMessage,
        clock: Option<DateTime<Utc>>,
    ) -> Result<Vec<traffic_policy_value::RuleBinding>> {
        let Some(mysql) = self
            .compiled
            .as_ref()
            .and_then(|compiled| compiled.mysql.as_ref())
        else {
            return Ok(Vec::new());
        };
        traffic_protocol_mysql::native::response_field_bindings(
            source,
            clock,
            self.metadata(),
            |origin| mysql.field(&origin.table, &origin.column),
        )
    }
    fn native_request_auth(&self) -> Option<traffic_policy_value::auth::Matcher> {
        self.global_json()
            .and_then(crate::policy::CompiledJsonPolicy::auth_matcher)
    }
    fn storage_row_key(&self, protocol: ProtocolId, table: &str) -> Option<&[String]> {
        (protocol.as_str() == "mysql").then_some(())?;
        self.compiled.as_ref()?.mysql.as_ref()?.row_key(table)
    }
    fn native_request_projection(
        &self,
        protocol: ProtocolId,
        endpoint: &Endpoint,
        request: Arc<dyn ProtocolMessage>,
        source: Option<&Value>,
    ) -> Result<Arc<dyn ProtocolMessage>> {
        if !matches!(protocol.as_str(), "http" | "https") {
            return Ok(request);
        }
        let Some(http) = self
            .compiled
            .as_ref()
            .and_then(|compiled| compiled.http.as_ref())
        else {
            return traffic_protocol_http::request_sigv4::request(&[], endpoint, request, source);
        };
        let signed = traffic_protocol_http::request_sigv4::request(
            &http.request_sigv4,
            endpoint,
            request.clone(),
            source,
        )?;
        if !Arc::ptr_eq(&request, &signed) {
            return Ok(signed);
        }
        traffic_protocol_http::request_metadata::request(
            &http.request_metadata,
            endpoint,
            request,
            source,
        )
    }
    fn may_bind_native_documents(&self) -> bool {
        self.global_json()
            .is_some_and(|policy| !policy.fields.is_empty())
    }
    fn can_skip_response_rules(&self, protocol: &str) -> bool {
        if protocol == "redis" && self.reviewed_requests.values().any(|rule| {
            matches!(
                rule,
                traffic_engine_config::config::reviewed_requests::RequestPolicy::RedisPublish { .. }
            )
        }) {
            // Explicit RPC mappings can require a correlated callback.
            return false;
        }
        self.global_json().is_none_or(|plan| {
            plan.fields.is_empty()
                && !plan.infers_positional_identities()
                && plan.signatures.is_empty()
                && !traffic_extensions::policies().has_inferers()
        }) && (protocol != "mysql"
            || self
                .compiled
                .as_ref()
                .is_none_or(|plan| plan.mysql.is_none()))
    }
    fn redis_script_key_count(&self, sha: &str) -> Option<usize> {
        self.compiled
            .as_ref()?
            .redis
            .as_ref()?
            .script_key_counts
            .get(sha)
            .copied()
    }
    fn redis_dynamic_ttl(&self, source_key: &[u8]) -> bool {
        self.compiled
            .as_ref()
            .and_then(|compiled| compiled.redis.as_ref())
            .is_some_and(|redis| redis.has_dynamic_ttl(source_key))
    }
    fn begin_case(&self, case: &str) {
        Self::begin_case(self, case);
    }
    fn clear_case_values(&self, case: &str) {
        Self::clear_time_copies(self, case);
        Self::clear_identities(self, case);
    }

    fn preview_identity_pairs(
        &self,
        scope: &str,
        pairs: &[IdentityPair],
        case_owned: bool,
    ) -> Result<IdentityDecision> {
        if case_owned {
            Self::preview_identity_pairs(self, scope, pairs)
        } else {
            Self::preview_run_identity_pairs(self, scope, pairs)
        }
    }

    fn preview_inferred_request_identities(
        &self,
        scope: &str,
        pairs: &[IdentityPair],
    ) -> Result<IdentityDecision> {
        self.values.preview_inferred_request(scope, pairs)
    }

    fn inferred_request_mapping_cost(&self, scope: &str, pairs: &[IdentityPair]) -> Result<usize> {
        Ok(self.values.ranked_request_identities(scope, pairs)?.1)
    }
    fn rank_inferred_request_identities(
        &self,
        scope: &str,
        pairs: &[IdentityPair],
    ) -> Result<(IdentityDecision, usize)> {
        self.values.ranked_request_identities(scope, pairs)
    }
    fn identity_deliveries(
        &self,
        scope: &str,
        selected: &[IdentityDelivery<'_>],
    ) -> Result<(Vec<Value>, IdentityDecision)> {
        Self::identity_deliveries(self, scope, selected)
    }

    fn commit_comparison(&self, comparison: Comparison, identity: IdentityDecision) -> Result<()> {
        ensure!(
            comparison.passed(),
            "failed value comparison cannot commit identities"
        );
        let proofs = Self::sql_time_proofs(&comparison);
        let mut decision = Decision::from_value_comparison(comparison);
        decision.identity = Some(identity);
        Self::commit(self, decision)?;
        if let Some(proofs) = proofs {
            self.remember_sql_times(proofs);
        }
        Ok(())
    }

    fn contract_clocks(
        &self,
        case: Option<&str>,
        source_dependency: Option<DateTime<Utc>>,
        target_dependency: Option<DateTime<Utc>>,
        source_delivery: Option<DateTime<Utc>>,
        target_delivery: Option<DateTime<Utc>>,
    ) -> AnchorClocks {
        Self::contract_clocks(
            self,
            case,
            source_dependency,
            target_dependency,
            source_delivery,
            target_delivery,
        )
    }
}

impl RequestRuleRuntime for RequestContracts {
    type PreparedInput = PreparedDerivedInputs;

    fn native_rules(&self) -> Arc<dyn ValueRuleHost> {
        Arc::new(self.clone())
    }
    fn configure_pre_match(&mut self, enabled: bool) {
        Self::configure_pre_match(self, enabled);
    }
    fn configure_witnesses(
        &mut self,
        witnesses: crate::policy_evidence::WitnessStore,
        observe: bool,
    ) -> Result<()> {
        Self::configure_witnesses(self, witnesses, observe)
    }
    fn prepare_case_rules(
        &self,
        case: &str,
    ) -> Result<crate::replay::execution_plan::PreparedCaseRules> {
        Self::prepare_case_rules(self, case)
    }
    fn request_begin(&self, case: &str) -> Result<()> {
        Self::request_begin(self, case)
    }
    fn request_times(&self, case: &str) -> ClockPair {
        Self::request_times(self, case)
    }
    fn case_flags(&self, case: &str) -> BTreeMap<String, Value> {
        BTreeMap::from([(
            "has_response_time_copies".into(),
            serde_json::json!(self.has_time_copies(case)),
        )])
    }
    fn clear_case_values(&self, case: &str) {
        Self::clear_time_copies(self, case);
        Self::clear_identities(self, case);
    }
    fn control_is_read_only(&self, command: &str) -> bool {
        self.values.control_is_read_only(command)
    }
    fn control(
        &self,
        case: Option<&str>,
        command: &str,
        parameters: &BTreeMap<String, traffic_value::Value>,
    ) -> Result<Option<Value>> {
        if command == "session_uuid_references" {
            return self.values.control(case, command, parameters);
        }
        response_constraints::control(self, case, command, parameters)
    }
    fn prepare_derived_inputs(
        &self,
        case: &str,
        sent_at: DateTime<Utc>,
        actual: &Value,
    ) -> Result<Self::PreparedInput> {
        Self::prepare_derived_inputs(self, case, sent_at, actual)
    }
    fn commit_derived_inputs(&self, prepared: Self::PreparedInput) -> Result<()> {
        Self::commit_derived_inputs(self, prepared)
    }
    fn hypothesis_attempts(&self) -> Vec<HypothesisAttempt> {
        Self::hypothesis_attempts(self)
    }
    fn hypothesis_coverage_error(&self) -> Option<String> {
        Self::hypothesis_coverage_error(self)
    }
    fn hypothesis_journal_manifest(
        &self,
    ) -> Option<crate::policy_evidence::hypotheses::JournalManifest> {
        Self::hypothesis_journal_manifest(self)
    }
    fn pre_match_reports(&self) -> Vec<crate::value_contract::pre_match::Candidate> {
        Self::pre_match_reports(self)
    }
    fn policy_inferences(&self) -> traffic_contract::compare::InferenceTrace {
        self.state
            .lock()
            .expect("request contracts")
            .policy_inferences
            .clone()
    }
    fn await_hypotheses_durable(&self) -> NativeFuture<'_, ()> {
        Box::pin(Self::await_hypotheses_durable(self))
    }
}
