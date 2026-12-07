//! Registered protocol facts use the shared inventory, rules and delivery host.
use super::*;
use traffic_model::recording::{CaptureMetadata, ProtocolRef};
use traffic_protocol::{
    ProtocolId,
    connection::{DriverPrelude, Endpoint, ReplaySessionStep},
};
use traffic_replay::exchange::{ExchangeInventory, SourceContext};

pub mod diagnosis;
mod global_report;
mod http_request_auth;
mod http_request_time;
mod redis_storage;
mod report;
pub mod request;
mod storage;
mod stored;
pub use report::ProtocolReport;
pub use storage::{StorageDelivery, StorageReceipt};
pub use stored::{LoadedResponse, ResponsePreparation};

#[derive(Debug)]
pub struct Inventory {
    pub inputs: traffic_replay::input::InputActivity,
    pub tls: Option<Arc<dyn traffic_protocol::connection::TlsServer>>,
    pub core: ExchangeInventory<crate::value_extensions::ValueRules>,
    global_usage: BTreeMap<ProtocolId, traffic_replay::report::Usage>,
    pub providers: Arc<crate::protocols::DependencyProviders>,
    pub contracts: Arc<dyn policy::ValueRuleHost>,
    event_session_request_projection: Option<Arc<dyn policy::ValueRuleHost>>,
    pub order: admission::RequestOrder,
    failures: Vec<report::RequestFailure>,
    failure_counts: BTreeMap<(String, Option<String>), usize>,
    matched: BTreeMap<String, usize>,
    recorded: BTreeMap<(ReplaySource, Option<String>, Uuid, u32), String>,
    captures: BTreeMap<(String, Uuid), Option<usize>>,
    optional_references: BTreeMap<String, BTreeSet<ProtocolRef>>,
    redis_storage: redis_storage::Storage,
    mysql_storage: BTreeMap<Endpoint, traffic_protocol_mysql::native::readback::Storage>,
    redis_rpc_bindings: traffic_protocol_redis::native::RpcBindings,
    redis_publications: traffic_protocol_redis::native::PublicationEchoes,
    prepare_redis_storage: bool,
    pub(crate) event_session: bool,
    streaming_session: bool,
    event_session_exclusions: BTreeMap<u64, DriverPreludeExclusion>,
    event_session_preludes: BTreeMap<ProtocolRef, DriverPrelude>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DriverPreludeExclusion {
    pub sequence: u64,
    pub reference: ProtocolRef,
    pub proof: DriverPrelude,
}

enum StoredExchange {
    Request(crate::dependency_index::RecordRef),
    Emission(crate::dependency_index::RecordRef),
}

impl Inventory {
    pub fn new(providers: Arc<crate::protocols::DependencyProviders>) -> Self {
        Self {
            inputs: Default::default(),
            tls: None,
            core: Default::default(),
            global_usage: Default::default(),
            providers,
            contracts: crate::value_extensions::strict_values(),
            event_session_request_projection: None,
            order: Default::default(),
            failures: Default::default(),
            matched: Default::default(),
            recorded: Default::default(),
            failure_counts: Default::default(),
            captures: Default::default(),
            optional_references: Default::default(),
            redis_storage: Default::default(),
            mysql_storage: Default::default(),
            redis_rpc_bindings: Default::default(),
            redis_publications: Default::default(),
            prepare_redis_storage: true,
            event_session: false,
            streaming_session: false,
            event_session_exclusions: BTreeMap::new(),
            event_session_preludes: BTreeMap::new(),
        }
    }

    pub fn prepare_event_session(&mut self) {
        self.event_session = true;
    }

    pub fn observe_session_request(
        &mut self,
        index: usize,
        target: &dyn traffic_protocol::message::ProtocolMessage,
        at_head: bool,
    ) -> Result<()> {
        let exchange = &self.core.exchanges[index];
        let capture = exchange.source.capture.as_ref();
        if at_head && let Some(capture) = capture {
            self.redis_publications.advance(capture.started_at);
        }
        if self.event_session
            && exchange.protocol.as_str() == "redis"
            && let Some(source) = exchange.native.request()
        {
            self.redis_rpc_bindings
                .observe_publish(&exchange.native.endpoint, source, target)?;
            if let Some(capture) = capture {
                self.redis_publications
                    .observe(&exchange.native, capture, source, target);
            }
        }
        Ok(())
    }

    pub fn configure_event_session_request_projection(
        &mut self,
        policy: Option<Arc<dyn policy::ValueRuleHost>>,
    ) {
        self.event_session_request_projection = policy;
    }

    pub fn event_session_request_projection(&self) -> Option<Arc<dyn policy::ValueRuleHost>> {
        self.event_session_request_projection.clone()
    }

    pub fn configure_streaming_contracts(
        &mut self,
        contracts: Arc<dyn policy::ValueRuleHost>,
    ) -> Result<()> {
        ensure!(
            self.event_session && self.core.exchanges.is_empty(),
            "streaming contracts must be configured before the first Session dependency"
        );
        self.contracts = contracts;
        self.streaming_session = true;
        Ok(())
    }

    pub fn event_session_exclusions(&self) -> &BTreeMap<u64, DriverPreludeExclusion> {
        &self.event_session_exclusions
    }

    pub fn has_driver_prelude(&self, reference: &ProtocolRef, proof: DriverPrelude) -> bool {
        self.event_session_preludes.get(reference) == Some(&proof)
    }

    pub fn exclude_driver_prelude(&mut self, event: &Value, proof: DriverPrelude) -> Result<()> {
        let capture: CaptureMetadata = serde_json::from_value(event["capture"].clone())?;
        ensure!(
            self.event_session && capture.semantic_required && capture.sequence > 0,
            "driver-prelude proof does not identify a mandatory Source event"
        );
        let exclusion = DriverPreludeExclusion {
            sequence: capture.sequence,
            reference: capture.protocol_ref,
            proof,
        };
        self.event_session_preludes
            .insert(exclusion.reference.clone(), proof);
        ensure!(
            self.event_session_exclusions
                .insert(exclusion.sequence, exclusion)
                .is_none(),
            "duplicate driver-prelude exclusion at Source sequence {}",
            capture.sequence
        );
        Ok(())
    }

    /// Select the storage path once, before loading Source dependencies.
    pub fn configure_storage_preparation(&mut self, policy: Option<&dyn policy::ValueRuleHost>) {
        let redis = self.providers.bindings().for_protocol("redis");
        self.prepare_redis_storage = self.event_session
            || !redis.request.is_empty()
            || !redis.response.is_empty()
            || policy.is_some_and(policy::ValueRuleHost::may_bind_native_documents);
    }

    pub fn register(
        &mut self,
        event: &Value,
        source: ReplaySource,
        case: Option<&str>,
        position: usize,
        targets: &mut BTreeMap<TargetKey, ReplayTarget>,
        secrets: &dyn traffic_protocol::evidence::EvidenceSecrets,
    ) -> Result<()> {
        self.register_scoped(event, source, case, position, targets, secrets, None)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_scoped(
        &mut self,
        event: &Value,
        source: ReplaySource,
        case: Option<&str>,
        position: usize,
        targets: &mut BTreeMap<TargetKey, ReplayTarget>,
        secrets: &dyn traffic_protocol::evidence::EvidenceSecrets,
        session_step: Option<ReplaySessionStep>,
    ) -> Result<()> {
        let registered = self.register_source(
            event,
            source,
            case,
            position,
            targets,
            secrets,
            None,
            session_step,
        )?;
        ensure!(
            !self.event_session || event["capture"]["semantic_required"] != true || registered,
            "mandatory {} dependency at Source sequence {} has no executable session Replay slot",
            event["event_type"],
            event["capture"]["sequence"],
        );
        Ok(())
    }

    pub fn register_stored_emission(
        &mut self,
        event: &Value,
        source: ReplaySource,
        targets: &mut BTreeMap<TargetKey, ReplayTarget>,
        reference: crate::dependency_index::RecordRef,
        secrets: &dyn traffic_protocol::evidence::EvidenceSecrets,
    ) -> Result<bool> {
        self.register_source(
            event,
            source,
            None,
            reference.location.line,
            targets,
            secrets,
            Some(StoredExchange::Emission(reference)),
            None,
        )
    }

    pub fn register_stored_request(
        &mut self,
        metadata: &Value,
        source: ReplaySource,
        targets: &mut BTreeMap<TargetKey, ReplayTarget>,
        reference: crate::dependency_index::RecordRef,
        secrets: &dyn traffic_protocol::evidence::EvidenceSecrets,
        step: Option<ReplaySessionStep>,
    ) -> Result<bool> {
        if !self
            .providers
            .event_provider(metadata)
            .and_then(|entry| entry.provider.native_protocol())
            .is_some_and(|protocol| protocol.defers_recorded_response())
        {
            return Ok(false);
        }
        let request = reference.load_request()?;
        self.register_loaded_request(&request, source, targets, reference, secrets, step)
    }

    /// Register a projected request whose response remains in the Source store.
    pub fn register_loaded_request(
        &mut self,
        request: &Value,
        source: ReplaySource,
        targets: &mut BTreeMap<TargetKey, ReplayTarget>,
        reference: crate::dependency_index::RecordRef,
        secrets: &dyn traffic_protocol::evidence::EvidenceSecrets,
        step: Option<ReplaySessionStep>,
    ) -> Result<bool> {
        self.register_source(
            request,
            source,
            None,
            reference.location.line,
            targets,
            secrets,
            Some(StoredExchange::Request(reference)),
            step,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn register_source(
        &mut self,
        event: &Value,
        source: ReplaySource,
        case: Option<&str>,
        position: usize,
        targets: &mut BTreeMap<TargetKey, ReplayTarget>,
        secrets: &dyn traffic_protocol::evidence::EvidenceSecrets,
        stored: Option<StoredExchange>,
        session_step: Option<ReplaySessionStep>,
    ) -> Result<bool> {
        let Some(entry) = self.providers.event_provider(event) else {
            ensure!(
                !self.providers.evidence().supports_replay(event),
                "native Replay evidence has no registered connection provider"
            );
            return Ok(false);
        };
        let Some(native) = entry.provider.native_protocol() else {
            ensure!(
                !self.providers.evidence().supports_replay(event),
                "native Replay evidence has no registered session capability"
            );
            return Ok(false);
        };
        let exchange = match stored {
            Some(StoredExchange::Emission(reference)) => {
                let Some(exchange) = native.recorded_emission(
                    event,
                    Arc::new(stored::Response {
                        reference,
                        providers: self.providers.clone(),
                        protocol: entry.kind,
                        structure: native.recorded_emission_structure(event),
                    }),
                )?
                else {
                    return Ok(false);
                };
                Some(exchange)
            }
            Some(StoredExchange::Request(reference)) => {
                Some(native.recorded_request_with_stored_response(
                    event,
                    Arc::new(stored::Response {
                        reference,
                        providers: self.providers.clone(),
                        protocol: entry.kind,
                        structure: None,
                    }),
                )?)
            }
            None if self.event_session => native.recorded_session_exchange(event, secrets)?,
            None => native.recorded_exchange_with_secrets(event, secrets)?,
        };
        let Some(mut exchange) = exchange else {
            ensure!(
                event["capture"]["semantic_required"] != true
                    || !self.providers.evidence().supports_replay(event),
                "mandatory native Replay evidence has no executable exchange"
            );
            return Ok(false);
        };
        ensure!(
            self.providers.evidence().supports_replay(event),
            "native exchange has incomplete or unsupported evidence"
        );
        let capture: Option<CaptureMetadata> = event
            .get("capture")
            .map(|value| serde_json::from_value(value.clone()))
            .transpose()?;
        if let Some(capture) = &capture {
            ensure!(
                capture.protocol_ref == exchange.reference,
                "native exchange disagrees with its capture reference"
            );
            let key = (
                source,
                case.map(ToOwned::to_owned),
                capture.exchange_id,
                capture.effect_index,
            );
            if !self.streaming_session
                && let Some(previous) = self.recorded.get(&key)
            {
                ensure!(
                    *previous == crate::policy_evidence::digest(&serde_json::to_vec(event)?),
                    "native Source capture changed between registrations"
                );
                return Ok(true);
            }
            if let Some(case) = case {
                ensure!(
                    !self
                        .captures
                        .contains_key(&(case.into(), capture.exchange_id)),
                    "native request capture has multiple executable exchanges"
                );
            }
        }
        exchange.endpoint.host = normalize_host(&exchange.endpoint.host);
        ensure!(
            !exchange.endpoint.host.is_empty() && exchange.endpoint.port != 0,
            "native exchange endpoint is invalid"
        );
        let target = TargetKey {
            host: exchange.endpoint.host.clone(),
            port: exchange.endpoint.port,
        };
        let protocol = entry.kind;
        let connection_protocol = native
            .recorded_protocol(event)?
            .map(ReplayProtocol::new)
            .unwrap_or_else(|| ReplayProtocol::registered(protocol));
        register_replay_target(targets, &target, connection_protocol)?;
        if let Some(case) = case {
            ensure!(
                !self.is_optional_reference(case, &exchange.reference),
                "native Source reference is ambiguous in its Case inventory"
            );
        }
        if session_step == Some(ReplaySessionStep::Optional) {
            ensure!(
                self.providers.evidence().capture_complete(event),
                "optional native Source capture has incomplete evidence"
            );
            if let Some(case) = case.filter(|_| source == ReplaySource::Case) {
                ensure!(
                    self.core
                        .resolve_reference(case, &exchange.reference)?
                        .is_none(),
                    "native Source reference is ambiguous in its Case inventory"
                );
                self.optional_references
                    .entry(case.into())
                    .or_default()
                    .insert(exchange.reference);
            }
            self.remember_capture(source, case, capture, event, None)?;
            return Ok(false);
        }
        if let Some(policy) = self.event_session_request_projection.as_ref()
            && let traffic_protocol::connection::RecordedInput::Request(request) =
                &mut exchange.input
        {
            *request = policy.native_request_projection(
                protocol.id(),
                &exchange.endpoint,
                request.clone(),
                Some(event),
            )?;
        }
        let prepared = self
            .prepared_messages(&exchange, case, capture.as_ref(), self.contracts.as_ref())
            .with_context(|| match &capture {
                Some(capture) => format!(
                    "prepare Source {} contracts at sequence {}",
                    protocol.as_str(),
                    capture.sequence
                ),
                None => format!("prepare Source {} contracts", protocol.as_str()),
            })?;
        let delivery = self
            .providers
            .bindings()
            .for_protocol(protocol.as_str())
            .rebase_time;
        let index = self.core.register_prepared(
            protocol.id(),
            exchange,
            SourceContext {
                source,
                case_id: case.map(ToOwned::to_owned),
                position: u64::try_from(position)?,
                capture: capture.clone(),
            },
            delivery,
            prepared,
        )?;
        self.core.set_session_step(index, session_step);
        if self.prepare_redis_storage {
            self.redis_storage
                .register(&self.core.exchanges[index], event, self.event_session);
        }
        self.remember_capture(source, case, capture, event, Some(index))?;
        Ok(true)
    }

    fn remember_capture(
        &mut self,
        source: ReplaySource,
        case: Option<&str>,
        capture: Option<CaptureMetadata>,
        event: &Value,
        index: Option<usize>,
    ) -> Result<()> {
        if self.streaming_session {
            return Ok(());
        }
        if let Some(case) = case
            && let Some(capture) = &capture
        {
            self.captures
                .insert((case.into(), capture.exchange_id), index);
        }
        if let Some(capture) = capture {
            self.recorded.insert(
                (
                    source,
                    case.map(ToOwned::to_owned),
                    capture.exchange_id,
                    capture.effect_index,
                ),
                crate::policy_evidence::digest(&serde_json::to_vec(event)?),
            );
        }
        Ok(())
    }

    fn prepared_messages(
        &self,
        exchange: &traffic_protocol::connection::RecordedExchange,
        case: Option<&str>,
        capture: Option<&CaptureMetadata>,
        contracts: &dyn policy::ValueRuleHost,
    ) -> Result<(
        Option<traffic_policy_value::PreparedMessage>,
        Option<traffic_policy_value::PreparedMessage>,
    )> {
        let (clocks, delivered) =
            stored::recorded_clocks(contracts, case, capture, exchange.response_delay);
        let rules = self
            .providers
            .bindings()
            .for_protocol(exchange.reference.protocol());
        let http = matches!(exchange.reference.protocol(), "http" | "https");
        let managed_http_request = http && self.event_session;
        let (mut request_bindings, request_policy, infer_unclaimed) =
            match contracts.native_request_bindings(exchange)? {
                Some(bindings) => (bindings, None, false),
                None => {
                    let mut bindings = rules.request;
                    if managed_http_request {
                        bindings.extend(contracts.reviewed_http_query_bindings(exchange)?);
                    }
                    if let Some(request) = exchange.request() {
                        bindings.extend(contracts.additional_request_bindings(request)?);
                        bindings.extend(http_request_time::binding(request, clocks, &bindings)?);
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
            && let Some(binding) = request_bindings.iter_mut().find(|binding| {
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
                let mut prepared = crate::value_extensions::prepare_message_with_policy(
                    request,
                    &request_bindings,
                    request_policy,
                )?;
                if managed_http_request {
                    use traffic_protocol_http::{
                        headers::deferred_request_header_name,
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
                        .with_request_integrity(request_integrity);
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
                let prepared = prepared.with_cache_key(request, &exchange.endpoint)?;
                if http {
                    let fallback = http_request_auth::Fallback::new(
                        contracts.native_request_auth().unwrap_or_default(),
                    );
                    let fallback = if managed_http_request {
                        fallback.with_inferred_uri_values(
                            &exchange.endpoint,
                            contracts.document_policy(clocks),
                        )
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
        if let Some(request) = &request {
            contracts.observe_source_comparison(request);
        }
        let prepared_response = response
            .map(|response| {
                self.prepare_response_message(exchange, clocks, delivered, response, contracts)
            })
            .transpose()?;
        Ok((prepared_request, prepared_response))
    }

    fn prepare_response_message(
        &self,
        exchange: &traffic_protocol::connection::RecordedExchange,
        clocks: traffic_contract::compare::AnchorClocks,
        delivered: Option<DateTime<Utc>>,
        response: &dyn traffic_protocol::message::MessageEncoder,
        contracts: &dyn policy::ValueRuleHost,
    ) -> Result<traffic_policy_value::PreparedMessage> {
        let policy = contracts.document_policy(stored::response_policy_clocks(clocks, delivered));
        let rules = self
            .providers
            .bindings()
            .for_protocol(exchange.reference.protocol());
        let time_bindings = contracts.response_time_bindings(response, clocks.dependency.source)?;
        let time_rebases = time_bindings
            .iter()
            .map(|binding| binding.rule.id.clone())
            .collect();
        let mut bindings = rules.response;
        bindings.extend(time_bindings);
        let prepared =
            crate::value_extensions::prepare_message_with_policy(response, &bindings, policy)?
                .with_response_time_rebases(time_rebases);
        let mut clocks = stored::comparison_clocks(clocks);
        clocks.observation = Some(clocks.delivery);
        let comparison = prepared.compare_source_coverage(clocks, contracts.metadata());
        ensure!(
            comparison.passed(),
            "Source projected response contract failed: {:?}",
            comparison.differences
        );
        contracts.observe_source_comparison(&comparison);
        Ok(prepared)
    }

    pub fn install_contracts(&mut self, contracts: Arc<dyn policy::ValueRuleHost>) -> Result<()> {
        let prepared = self
            .core
            .exchanges
            .iter()
            .map(|exchange| {
                self.prepared_messages(
                    &exchange.native,
                    exchange.source.case_id.as_deref(),
                    exchange.source.capture.as_ref(),
                    contracts.as_ref(),
                )
            })
            .collect::<Result<Vec<_>>>()?;
        for (exchange, (request, response)) in self.core.exchanges.iter_mut().zip(prepared) {
            exchange.request = request;
            exchange.response = response;
            if self.prepare_redis_storage {
                self.redis_storage.observe_value_policy(exchange);
            }
        }
        self.contracts = contracts;
        Ok(())
    }
    pub fn recorded_sequence(&self, index: usize) -> Option<u64> {
        self.core
            .exchanges
            .get(index)?
            .source
            .capture
            .as_ref()
            .map(|capture| capture.sequence)
    }

    pub fn has_in_flight(&self) -> bool {
        self.inputs.has_in_flight()
            || self.core.exchanges.iter().any(|exchange| {
                matches!(
                    self.core
                        .lifecycle
                        .live_status(exchange.index, exchange.status),
                    ReplayExchangeStatus::Responding
                        | ReplayExchangeStatus::AwaitingClientTermination
                )
            })
    }

    pub fn has_case_in_flight(&self) -> bool {
        self.inputs.has_case_in_flight()
            || self.core.exchanges.iter().any(|exchange| {
                exchange.source.source == ReplaySource::Case
                    && matches!(
                        self.core
                            .lifecycle
                            .live_status(exchange.index, exchange.status),
                        ReplayExchangeStatus::Responding
                            | ReplayExchangeStatus::AwaitingClientTermination
                    )
            })
    }

    /// A known optional capture has no Target-delivery slot.
    pub fn resolve(&self, case: &str, exchange_id: Uuid) -> Result<Option<usize>> {
        self.captures
            .get(&(case.into(), exchange_id))
            .copied()
            .context("native capture reference is absent from its Case inventory")
    }

    pub fn is_optional_reference(&self, case: &str, reference: &ProtocolRef) -> bool {
        self.optional_references
            .get(case)
            .is_some_and(|references| references.contains(reference))
    }

    pub fn in_flight_diagnostic(&self) -> Value {
        let pending = self.core.exchanges.iter().filter(|exchange| {
            exchange.source.source == ReplaySource::Case
                && matches!(
                    self.core
                        .lifecycle
                        .live_status(exchange.index, exchange.status),
                    ReplayExchangeStatus::Responding
                        | ReplayExchangeStatus::AwaitingClientTermination
                )
        });
        let count = pending.clone().count();
        let rows: Vec<_> = pending.take(4).map(|exchange| serde_json::json!({
            "protocol":exchange.protocol,"case_id":exchange.source.case_id,"reference":exchange.native.reference
        })).collect();
        serde_json::json!({"count":count,"references":rows,"omitted":count.saturating_sub(4)})
    }

    const EVENT_SESSION_VALUE_SCOPE: &str = "session";

    pub fn configure_session_identities(&self, dependency_count: usize) -> Result<()> {
        ensure!(
            self.event_session,
            "session identities require event Session Replay"
        );
        self.contracts
            .configure_session_identities(Self::EVENT_SESSION_VALUE_SCOPE, dependency_count)
    }

    pub fn commit_session_response_identities(
        &self,
        pairs: &[traffic_contract::identity::IdentityPair],
    ) -> Result<()> {
        ensure!(
            self.event_session,
            "session response identities require event Session Replay"
        );
        let identity =
            self.contracts
                .preview_identity_pairs(Self::EVENT_SESSION_VALUE_SCOPE, pairs, false)?;
        self.contracts
            .commit_comparison(Default::default(), identity)
    }

    pub fn scope(&self, index: usize) -> String {
        if self.event_session {
            return Self::EVENT_SESSION_VALUE_SCOPE.into();
        }
        let exchange = &self.core.exchanges[index];
        if let Some(case) = &exchange.source.case_id {
            return case.clone();
        }
        let owner = exchange
            .source
            .capture
            .as_ref()
            .map(|capture| &capture.attribution);
        let identity = crate::policy_evidence::digest(
            &serde_json::to_vec(&owner).expect("capture owner serializes"),
        );
        format!("run:{identity}")
    }

    pub fn clocks(
        &self,
        index: usize,
        observed: DateTime<Utc>,
        delivery: bool,
    ) -> traffic_contract::compare::AnchorClocks {
        let exchange = &self.core.exchanges[index];
        let start = exchange
            .source
            .capture
            .as_ref()
            .map(|capture| capture.started_at);
        let source_delivery = start.and_then(|start| {
            chrono::Duration::from_std(exchange.native.response_delay)
                .ok()
                .and_then(|duration| start.checked_add_signed(duration))
        });
        let delivered_at = Utc::now();
        let mut clocks = self.contracts.contract_clocks(
            exchange.source.case_id.as_deref(),
            start,
            Some(observed),
            source_delivery,
            delivery.then_some(delivered_at),
        );
        if delivery {
            clocks.observation = Some(traffic_contract::time::ClockPair {
                source: source_delivery,
                target: Some(delivered_at),
            });
        }
        clocks
    }
}

pub fn extend_index(
    providers: &crate::protocols::DependencyProviders,
    path: &Path,
    index: &mut crate::dependency_index::FileIndex,
    reader: &mut crate::dependency_index::RecordReader,
) -> Result<()> {
    let mut endpoints = Vec::new();
    for record in index.proof_records.iter().flatten() {
        let Some(entry) = providers.event_provider(&record.selector) else {
            continue;
        };
        let Some(native) = entry.provider.native_protocol() else {
            continue;
        };
        let raw = reader.read(path, &index.stamp, &record.location)?;
        let event = serde_json::from_slice(&raw)?;
        if let Some(endpoint) = native.recorded_endpoint(&event)? {
            endpoints.push((
                normalize_host(&endpoint.host),
                endpoint.port,
                native
                    .recorded_protocol(&event)?
                    .unwrap_or_else(|| entry.kind.id())
                    .as_str()
                    .to_owned(),
            ));
        }
    }
    for (host, port, protocol) in endpoints {
        index.register_endpoint(host, port, protocol);
    }
    Ok(())
}
