//! Decode and prepare Source exchanges before publishing them into the Replay inventory.
use super::{
    Inventory, ReplayProtocol, ReplaySource, ReplayTarget, TargetKey, messages, policy, stored,
};
use crate::{
    dependency_index::RecordRef,
    protocols::{DependencyProtocol, DependencyProviders},
    value_extensions::ValueRules,
};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use traffic_contract::compare::Comparison;
use traffic_model::recording::CaptureMetadata;
use traffic_protocol::{
    connection::{RecordedExchange, RecordedInput, ReplaySessionStep},
    evidence::EvidenceSecrets,
};
use traffic_replay::exchange::IndexedMessages;

pub enum SourcePayload {
    Request(RecordRef),
    Emission(RecordRef),
}

pub(super) struct ResolvedSource {
    pub(super) exchange: RecordedExchange,
    pub(super) capture: Option<CaptureMetadata>,
    pub(super) target: TargetKey,
    pub(super) protocol: DependencyProtocol,
    pub(super) connection_protocol: ReplayProtocol,
}

pub(super) struct PreparedMatch {
    pub(super) messages: IndexedMessages<ValueRules>,
    pub(super) observations: [Option<Comparison>; 2],
    pub(super) delivery: BTreeSet<String>,
}

pub struct PreparedSourceExchange {
    resolved: ResolvedSource,
    prepared: PreparedMatch,
}

/// The providers and policy installed before the Session stream starts.
pub struct SourcePreparation {
    providers: Arc<DependencyProviders>,
    contracts: Arc<dyn policy::ValueRuleHost>,
    request_projection: Option<Arc<dyn policy::ValueRuleHost>>,
    event_session: bool,
}

impl Inventory {
    pub fn source_preparation(&self) -> SourcePreparation {
        SourcePreparation {
            providers: self.providers.clone(),
            contracts: self.contracts.clone(),
            request_projection: self.event_session_request_projection(),
            event_session: self.event_session,
        }
    }

    pub fn register_prepared_session(
        &mut self,
        event: &Value,
        reference: &RecordRef,
        targets: &mut BTreeMap<TargetKey, ReplayTarget>,
        step: Option<ReplaySessionStep>,
        exchange: PreparedSourceExchange,
    ) -> Result<bool> {
        self.commit_source(
            event,
            ReplaySource::Startup,
            None,
            reference.location.line,
            targets,
            step,
            exchange.resolved,
            Some(exchange.prepared),
        )
    }
}

impl SourcePreparation {
    pub fn prepare_session(
        &self,
        event: &Value,
        secrets: &dyn EvidenceSecrets,
        payload: Option<SourcePayload>,
        step: Option<&ReplaySessionStep>,
    ) -> Result<Option<PreparedSourceExchange>> {
        if step == Some(&ReplaySessionStep::Optional) {
            return Ok(None);
        }
        let Some(mut resolved) =
            resolve(&self.providers, self.event_session, event, secrets, payload)?
        else {
            return Ok(None);
        };
        let protocol = resolved.protocol;
        project_request(
            self.request_projection.as_deref(),
            protocol,
            &mut resolved.exchange,
            event,
        )?;
        let mut observations = [None, None];
        let mut slots = observations.iter_mut();
        let messages = messages::MessagePreparation {
            providers: &self.providers,
            event_session: self.event_session,
        }
        .prepare(
            &resolved.exchange,
            None,
            resolved.capture.as_ref(),
            self.contracts.as_ref(),
            |comparison| *slots.next().expect("one observation per message") = Some(comparison),
        )
        .with_context(|| contract_context(protocol, resolved.capture.as_ref()))?;
        let delivery = self
            .providers
            .bindings()
            .for_protocol(protocol.as_str())
            .rebase_time
            .clone();
        let mut messages = IndexedMessages::new(messages)?;
        if resolved
            .capture
            .as_ref()
            .is_some_and(|capture| capture.semantic_required)
        {
            messages.prepare_streaming_request_fingerprint(&resolved.exchange, step);
        }
        Ok(Some(PreparedSourceExchange {
            resolved,
            prepared: PreparedMatch {
                messages,
                observations,
                delivery,
            },
        }))
    }
}

pub(super) fn project_request(
    policy: Option<&dyn policy::ValueRuleHost>,
    protocol: DependencyProtocol,
    exchange: &mut RecordedExchange,
    event: &Value,
) -> Result<()> {
    if let Some(policy) = policy
        && let RecordedInput::Request(request) = &mut exchange.input
    {
        *request = policy.native_request_projection(
            protocol,
            &exchange.endpoint,
            request.clone(),
            Some(event),
        )?;
    }
    Ok(())
}

pub(super) fn contract_context(
    protocol: DependencyProtocol,
    capture: Option<&CaptureMetadata>,
) -> String {
    match capture {
        Some(capture) => format!(
            "prepare Source {} contracts at sequence {}",
            protocol.as_str(),
            capture.sequence
        ),
        None => format!("prepare Source {} contracts", protocol.as_str()),
    }
}

pub(super) fn resolve(
    providers: &Arc<DependencyProviders>,
    event_session: bool,
    event: &Value,
    secrets: &dyn EvidenceSecrets,
    stored: Option<SourcePayload>,
) -> Result<Option<ResolvedSource>> {
    let Some(entry) = providers.event_provider(event) else {
        ensure!(
            !providers.evidence().supports_replay(event),
            "native Replay evidence has no registered connection provider"
        );
        return Ok(None);
    };
    let Some(native) = entry.provider.native_protocol() else {
        ensure!(
            !providers.evidence().supports_replay(event),
            "native Replay evidence has no registered session capability"
        );
        return Ok(None);
    };
    let exchange = match stored {
        Some(SourcePayload::Emission(reference)) => {
            let Some(exchange) = native.recorded_emission(
                event,
                Arc::new(stored::Response {
                    reference,
                    providers: providers.clone(),
                    protocol: entry.kind,
                    structure: native.recorded_emission_structure(event),
                }),
            )?
            else {
                return Ok(None);
            };
            Some(exchange)
        }
        Some(SourcePayload::Request(reference)) => {
            Some(native.recorded_request_with_stored_response(
                event,
                Arc::new(stored::Response {
                    reference,
                    providers: providers.clone(),
                    protocol: entry.kind,
                    structure: None,
                }),
            )?)
        }
        None if event_session => native.recorded_session_exchange(event, secrets)?,
        None => native.recorded_exchange_with_secrets(event, secrets)?,
    };
    let Some(mut exchange) = exchange else {
        ensure!(
            event["capture"]["semantic_required"] != true
                || !providers.evidence().supports_replay(event),
            "mandatory native Replay evidence has no executable exchange"
        );
        return Ok(None);
    };
    ensure!(
        providers.evidence().supports_replay(event),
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
    }
    exchange.endpoint.host = super::normalize_host(&exchange.endpoint.host);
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
    Ok(Some(ResolvedSource {
        exchange,
        capture,
        target,
        protocol,
        connection_protocol,
    }))
}
