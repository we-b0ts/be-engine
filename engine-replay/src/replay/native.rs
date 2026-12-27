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
mod messages;
mod mysql_rows;
mod redis_storage;
mod report;
pub mod request;
mod source;
mod storage;
mod stored;
pub use report::ProtocolReport;
pub use source::{PreparedSourceExchange, SourcePayload, SourcePreparation};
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
    ) -> Result<()> {
        let exchange = &self.core.exchanges[index];
        if self.event_session
            && exchange.protocol.as_str() == "redis"
            && !self.can_forward_recorded(index)
            && let Some(source) = exchange.native.request()
        {
            self.redis_rpc_bindings
                .observe_publish(&exchange.native.endpoint, source, target)?;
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
            Some(SourcePayload::Emission(reference)),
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
            Some(SourcePayload::Request(reference)),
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
        stored: Option<SourcePayload>,
        session_step: Option<ReplaySessionStep>,
    ) -> Result<bool> {
        let Some(loaded) =
            source::resolve(&self.providers, self.event_session, event, secrets, stored)?
        else {
            return Ok(false);
        };
        self.commit_source(
            event,
            source,
            case,
            position,
            targets,
            session_step,
            loaded,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_source(
        &mut self,
        event: &Value,
        source: ReplaySource,
        case: Option<&str>,
        position: usize,
        targets: &mut BTreeMap<TargetKey, ReplayTarget>,
        session_step: Option<ReplaySessionStep>,
        loaded: source::ResolvedSource,
        preparation: Option<source::PreparedMatch>,
    ) -> Result<bool> {
        let source::ResolvedSource {
            mut exchange,
            capture,
            target,
            protocol,
            connection_protocol,
        } = loaded;
        if let Some(capture) = &capture {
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
        let (messages, delivery) = match preparation {
            Some(prepared) => {
                for comparison in prepared.observations.iter().flatten() {
                    self.contracts.observe_source_comparison(comparison);
                }
                (prepared.messages, prepared.delivery)
            }
            None => {
                source::project_request(
                    self.event_session_request_projection.as_deref(),
                    protocol,
                    &mut exchange,
                    event,
                )?;
                let messages = self
                    .prepared_messages(&exchange, case, capture.as_ref(), self.contracts.as_ref())
                    .with_context(|| source::contract_context(protocol, capture.as_ref()))?;
                let delivery = self
                    .providers
                    .bindings()
                    .for_protocol(protocol.as_str())
                    .rebase_time
                    .clone();
                (
                    traffic_replay::exchange::IndexedMessages::new(messages)?,
                    delivery,
                )
            }
        };
        let index = self.core.register_indexed(
            protocol,
            exchange,
            SourceContext {
                source,
                case_id: case.map(ToOwned::to_owned),
                position: u64::try_from(position)?,
                capture: capture.clone(),
            },
            delivery,
            messages,
        )?;
        self.core.set_session_step(index, session_step);
        if self.prepare_redis_storage {
            self.redis_storage.register(
                &self.core.exchanges[index],
                event,
                self.event_session,
                self.event_session_request_projection.as_deref(),
            );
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

    fn message_preparation(&self) -> messages::MessagePreparation<'_> {
        messages::MessagePreparation {
            providers: &self.providers,
            event_session: self.event_session,
        }
    }

    fn prepared_messages(
        &self,
        exchange: &traffic_protocol::connection::RecordedExchange,
        case: Option<&str>,
        capture: Option<&CaptureMetadata>,
        contracts: &dyn policy::ValueRuleHost,
    ) -> Result<messages::PreparedPair> {
        self.message_preparation()
            .prepare(exchange, case, capture, contracts, |comparison| {
                contracts.observe_source_comparison(&comparison);
            })
    }

    fn prepare_response_message(
        &self,
        exchange: &traffic_protocol::connection::RecordedExchange,
        clocks: traffic_contract::compare::AnchorClocks,
        delivered: Option<DateTime<Utc>>,
        response: &dyn traffic_protocol::message::MessageEncoder,
        contracts: &dyn policy::ValueRuleHost,
    ) -> Result<traffic_policy_value::PreparedMessage> {
        let (message, comparison) = self
            .message_preparation()
            .response(exchange, clocks, delivered, response, contracts)?;
        contracts.observe_source_comparison(&comparison);
        Ok(message)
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
    let known: BTreeSet<_> = index
        .endpoints
        .iter()
        .map(|endpoint| {
            (
                endpoint.host.as_str(),
                endpoint.port,
                endpoint.protocol.as_str(),
            )
        })
        .collect();
    let mut endpoints = BTreeSet::new();
    for record in index.proof_records.iter().flatten() {
        let Some(entry) = providers.event_provider(&record.selector) else {
            continue;
        };
        let Some(native) = entry.provider.native_protocol() else {
            continue;
        };
        // A partial proof can confirm an existing destination. It cannot
        // independently add a listener or infer an unregistered protocol.
        if let Some(endpoint) = native.indexed_endpoint(&record.selector)
            && known.contains(&(
                endpoint.host.as_str(),
                endpoint.port,
                endpoint.protocol.as_str(),
            ))
        {
            continue;
        }
        let event = reader.read_value(path, &index.stamp, &record.location)?;
        if let Some(endpoint) = native.recorded_endpoint(&event)? {
            endpoints.insert((
                normalize_host(&endpoint.host),
                endpoint.port,
                native
                    .recorded_protocol(&event)?
                    .unwrap_or(entry.kind)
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
