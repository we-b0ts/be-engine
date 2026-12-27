//! Prepare immutable message contracts and collect their Source observations.
use super::{DateTime, Utc, http_request_auth, http_request_time, policy, stored};
use crate::protocols::DependencyProviders;
use anyhow::{Result, ensure};
use std::borrow::Cow;
use traffic_contract::{compare::AnchorClocks, compare::Comparison};
use traffic_model::recording::CaptureMetadata;
use traffic_policy_value::{PreparedMessage, RuleBinding};
use traffic_protocol::connection::RecordedExchange;
use traffic_protocol::message::MessageEncoder;

mod redis_expiration;

fn append(bindings: &mut Cow<'_, [RuleBinding]>, extra: Vec<RuleBinding>) {
    if !extra.is_empty() {
        if bindings.is_empty() {
            *bindings = Cow::Owned(extra);
        } else {
            bindings.to_mut().extend(extra);
        }
    }
}

pub(super) type PreparedPair = (Option<PreparedMessage>, Option<PreparedMessage>);

pub(super) struct MessagePreparation<'a> {
    pub(super) providers: &'a DependencyProviders,
    pub(super) event_session: bool,
}

impl MessagePreparation<'_> {
    pub(super) fn prepare(
        &self,
        exchange: &RecordedExchange,
        case: Option<&str>,
        capture: Option<&CaptureMetadata>,
        contracts: &dyn policy::ValueRuleHost,
        mut observe: impl FnMut(Comparison),
    ) -> Result<PreparedPair> {
        let (clocks, delivered) =
            stored::recorded_clocks(contracts, case, capture, exchange.response_delay);
        let rules = self
            .providers
            .bindings()
            .for_protocol(exchange.reference.protocol());
        let http = matches!(exchange.reference.protocol(), "http" | "https");
        let managed_http_request = http && self.event_session;
        let (mut request_bindings, request_policy, infer_unclaimed) = match contracts
            .native_request_bindings(exchange)?
        {
            Some(bindings) => (Cow::Owned(bindings), None, false),
            None => {
                let mut bindings = Cow::Borrowed(rules.request.as_slice());
                if managed_http_request {
                    append(
                        &mut bindings,
                        contracts.reviewed_http_query_bindings(exchange)?,
                    );
                }
                if let Some(request) = exchange.request() {
                    append(
                        &mut bindings,
                        contracts.additional_request_bindings(request)?,
                    );
                    if let Some(binding) = http_request_time::binding(request, clocks, &bindings)? {
                        bindings.to_mut().push(binding);
                    }
                }
                let document = if managed_http_request {
                    contracts.managed_http_request_document_policy(clocks)
                } else if self.event_session {
                    contracts.native_request_document_policy(
                        exchange.reference.protocol(),
                        exchange.request(),
                        clocks,
                    )
                } else {
                    contracts.document_policy(clocks)
                };
                (bindings, document, true)
            }
        };
        let align_callback = if self.event_session
            && !infer_unclaimed
            && exchange.reference.protocol() == "redis"
            && exchange
                .request()
                .is_some_and(|request| request.replay_has_correlated_callback())
            && let Some(binding) = request_bindings.to_mut().iter_mut().find(|binding| {
                use traffic_contract::rule::{FieldContract, IdentityFormat};
                binding.pointer == traffic_protocol_redis::socketio_rpc::CALLBACK_ID_POINTER
                    && binding.codec == traffic_contract::codec::Codec::Json
                    && binding.selector == serde_json::json!({"kind":"argument","index":1})
                    && matches!(&binding.rule.contract, FieldContract::Identity {
                        prefix,
                        format: IdentityFormat::Decimal,
                    } if prefix.is_empty())
            }) {
            std::sync::Arc::make_mut(&mut binding.rule).contract =
                traffic_contract::rule::FieldContract::Exact;
            true
        } else {
            false
        };
        let response = exchange
            .response
            .stored()
            .is_none()
            .then_some(exchange.response.as_ref());
        let prepared_request = exchange
            .request()
            .map(|request| -> Result<_> {
                let mut prepared = PreparedMessage::compile_with_policy(
                    request,
                    &request_bindings,
                    request_policy,
                    self.providers.bindings(),
                )?;
                if exchange.reference.protocol() == "redis"
                    && let Some(fallback) = redis_expiration::Fallback::select(request, contracts)
                {
                    prepared = prepared.with_request_fallback(fallback);
                }
                if managed_http_request {
                    use traffic_protocol_http::{
                        headers::{deferred_request_header_name, ignored_by_default},
                        message::{
                            align_managed_request, managed_request_candidate_structure,
                            request_integrity,
                        },
                    };
                    prepared = prepared
                        .with_position_scope(
                            request.position_operation(),
                            format!("[{}]:{}", exchange.endpoint.host, exchange.endpoint.port),
                        )
                        .with_deferred_request_headers(
                            managed_request_candidate_structure,
                            deferred_request_header_name,
                        )
                        .with_request_location_alignment(align_managed_request)
                        .with_request_integrity(request_integrity)
                        .with_ignored_deferred_headers(ignored_by_default);
                }
                if !infer_unclaimed {
                    if align_callback {
                        prepared = prepared
                            .with_position_scope(
                                "redis.socketio.callback",
                                format!("[{}]:{}", exchange.endpoint.host, exchange.endpoint.port),
                            )
                            .with_request_value_alignment(
                                traffic_protocol_redis::socketio_rpc::align_callback_counter,
                            );
                    }
                    return Ok(prepared);
                }
                let prepared = prepared.with_cache_key(request)?;
                if http {
                    let fallback = http_request_auth::Fallback::new(
                        contracts.native_request_auth().unwrap_or_default(),
                    );
                    let fallback = if managed_http_request {
                        let policy = contracts.document_policy(clocks);
                        let form_policy =
                            if traffic_protocol_http::form::is_urlencoded(prepared.projection()) {
                                policy.clone()
                            } else {
                                None
                            };
                        fallback
                            .with_inferred_uri_values(&exchange.endpoint, policy)
                            .with_form_identities(form_policy)
                    } else {
                        fallback
                    };
                    Ok(prepared.with_request_fallback(fallback))
                } else {
                    Ok(prepared)
                }
            })
            .transpose()?;
        let source_clocks = stored::comparison_clocks(clocks);
        let request = prepared_request
            .as_ref()
            .map(|prepared| prepared.compare_source_coverage(source_clocks, contracts.metadata()));
        ensure!(
            request.as_ref().is_none_or(|request| request.passed()),
            "Source projected request contract failed: {:?}",
            request.as_ref().map(|request| &request.differences),
        );
        if let Some(request) = request {
            observe(request);
        }
        let prepared_response = response
            .map(|response| {
                let (prepared, comparison) =
                    self.response(exchange, clocks, delivered, response, contracts)?;
                observe(comparison);
                Ok::<_, anyhow::Error>(prepared)
            })
            .transpose()?;
        Ok((prepared_request, prepared_response))
    }

    pub(super) fn response(
        &self,
        exchange: &RecordedExchange,
        clocks: AnchorClocks,
        delivered: Option<DateTime<Utc>>,
        response: &dyn MessageEncoder,
        contracts: &dyn policy::ValueRuleHost,
    ) -> Result<(PreparedMessage, Comparison)> {
        let prepared = prepare_response(
            self.providers,
            exchange.reference.protocol(),
            self.event_session,
            clocks,
            delivered,
            response,
            contracts,
        )?;
        let comparison = check_source(&prepared, clocks, contracts)?;
        Ok((prepared, comparison))
    }
}

pub(super) fn check_source(
    prepared: &PreparedMessage,
    clocks: AnchorClocks,
    contracts: &dyn policy::ValueRuleHost,
) -> Result<Comparison> {
    let mut clocks = stored::comparison_clocks(clocks);
    clocks.observation = Some(clocks.delivery);
    let comparison = prepared.compare_source_coverage(clocks, contracts.metadata());
    ensure!(
        comparison.passed(),
        "Source projected response contract failed: {:?}",
        comparison.differences
    );
    Ok(comparison)
}

pub(super) fn prepare_response(
    providers: &DependencyProviders,
    protocol: &str,
    event_session: bool,
    clocks: AnchorClocks,
    delivered: Option<DateTime<Utc>>,
    response: &dyn MessageEncoder,
    contracts: &dyn policy::ValueRuleHost,
) -> Result<PreparedMessage> {
    let rules = providers.bindings().for_protocol(protocol);
    if event_session && rules.response.is_empty() && contracts.can_skip_response_rules(protocol) {
        // Retain native slots for protocol framing and dependency ordering.
        return PreparedMessage::compile_response(response, &[], None, providers.bindings(), true);
    }
    let policy = contracts.document_policy(stored::response_policy_clocks(clocks, delivered));
    let field_bindings = contracts.response_field_bindings(response, clocks.dependency.source)?;
    let time_rebases = field_bindings
        .iter()
        .filter(|binding| binding.rule.contract.time().is_some())
        .map(|binding| binding.rule.id.clone())
        .collect();
    let mut bindings = Cow::Borrowed(rules.response.as_slice());
    append(&mut bindings, field_bindings);
    Ok(PreparedMessage::compile_response(
        response,
        &bindings,
        policy,
        providers.bindings(),
        event_session,
    )?
    .with_response_time_rebases(time_rebases))
}
