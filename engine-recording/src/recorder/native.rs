//! Recording host for registered native connection drivers.
pub mod listener;
#[cfg(test)]
mod tests;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use tokio::net::TcpStream;
use traffic_model::{
    observation::{RequestObservation, RequestScope},
    recording::ProtocolRef,
};
use traffic_protocol::{
    capture::CaptureSnapshot,
    connection::{
        CaptureExchange, CaptureHost, CaptureOutput, CaptureTransport, ConnectionInfo,
        NativeFuture, Operation,
    },
};

use crate::{
    AppState, access_policy::AccessDecision, active_case::DependencyTargets,
    protocols::DependencyProtocol,
};

pub async fn handle_connected(
    protocol: DependencyProtocol,
    client: TcpStream,
    upstream: TcpStream,
    state: AppState,
    info: ConnectionInfo,
) -> Result<()> {
    client.set_nodelay(true)?;
    upstream.set_nodelay(true)?;
    let native = state
        .dependency_providers()
        .provider(protocol)?
        .native_protocol()
        .context("registered dependency has no native connection capability")?;
    let session = native.capture_session(info.clone())?;
    let transport = CaptureTransport {
        termination: Default::default(),
        client: Some(traffic_protocol::transport::ConnectionControl::new(
            &client,
        )?),
        upstream: Some(traffic_protocol::transport::ConnectionControl::new(
            &upstream,
        )?),
    };
    let _connection = state.dependency_connections().register_observed(
        protocol.as_str(),
        &[&client, &upstream],
        &transport.termination,
    )?;
    let host = Arc::new(Host {
        state,
        protocol,
        info,
        transport,
    });
    session
        .run(Box::new(client), Box::new(upstream), host)
        .await
}

struct Host {
    state: AppState,
    protocol: DependencyProtocol,
    info: ConnectionInfo,
    transport: CaptureTransport,
}

impl Host {
    fn validate(&self, event: &CaptureSnapshot) -> Result<()> {
        ensure!(
            self.state
                .dependency_providers()
                .event_provider(event.payload())
                .is_some_and(|entry| entry.kind == self.protocol),
            "native capture event has a different registered owner"
        );
        Ok(())
    }
}

impl CaptureHost for Host {
    fn requires_sql_command_observation(&self) -> bool {
        self.state
            .inner
            .require_sql_command_observation
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn validate_request_observation(&self, observation: Option<&RequestObservation>) -> Result<()> {
        if !self.state.session_events() {
            return Ok(());
        }
        let observation = observation.context("dependency request is missing REPLAY.META")?;
        if let RequestScope::Case { case_id } = observation.scope {
            ensure!(
                self.state.inner.session_ingress.has_admitted_case(case_id),
                "dependency observation references an unknown Source case {case_id}"
            );
        }
        Ok(())
    }

    fn request_observation_failed(&self, error: &anyhow::Error) {
        if self.state.session_events() {
            self.state.fail_session_recording(format_args!(
                "{} observation: {error:#}",
                self.protocol.as_str()
            ));
        }
    }

    fn connection_id(&self) -> uuid::Uuid {
        self.state.recorder().capture.next_connection_id()
    }

    fn begin_message(
        &self,
        event: &CaptureSnapshot,
    ) -> NativeFuture<'_, Option<Box<dyn CaptureExchange>>> {
        // Stop admitting unsolicited input when the managed Source drains.
        // Keep request admission open for its unsubscribe and cleanup I/O.
        if self.state.session_events()
            && self.protocol == DependencyProtocol::Redis
            && self.state.inner.active_cases.is_quiescing()
        {
            return Box::pin(async { Ok(None) });
        }
        let ownership = self.validate(event).map(|()| {
            self.state
                .config()
                .process_owned_dependencies
                .iter()
                .filter(|rule| rule.matches_notification(event.payload()))
                .map(|rule| rule.name().to_owned())
                .collect::<Vec<_>>()
        });
        let reference = event.facts().reference.clone();
        Box::pin(async move {
            let ownership = ownership?;
            ensure!(
                reference.protocol() == self.protocol.as_str(),
                "native message reference changed protocol"
            );
            let tasks = &self.state.config().process_dependency_tasks;
            let definite = super::process_classification::definite_process(&ownership, tasks);
            let targets = self
                .state
                .inner
                .active_cases
                .current_targets_for_message(reference.clone(), definite);
            let targets = super::process_classification::classify(targets, ownership, tasks);
            ensure!(
                targets.capture.is_some(),
                "recording capture admission is closed"
            );
            Ok(Some(Box::new(Exchange {
                state: self.state.clone(),
                protocol: self.protocol,
                reference,
                targets,
            }) as Box<dyn CaptureExchange>))
        })
    }

    fn transport(&self) -> CaptureTransport {
        self.transport.clone()
    }
    fn accept_tls(
        &self,
        io: Box<dyn traffic_protocol::connection::ConnectionIo>,
        alpn: Vec<Vec<u8>>,
    ) -> NativeFuture<'_, Box<dyn traffic_protocol::connection::ConnectionIo>> {
        Box::pin(async move {
            let config = self
                .state
                .ca()
                .server_config_for_transport(&self.info.endpoint.host, alpn)?;
            let io = tokio_rustls::TlsAcceptor::from(config).accept(io).await?;
            Ok(Box::new(io) as Box<dyn traffic_protocol::connection::ConnectionIo>)
        })
    }
    fn begin(
        &self,
        reference: ProtocolRef,
        operation: Operation,
    ) -> NativeFuture<'_, Option<Box<dyn CaptureExchange>>> {
        self.begin_observed(reference, operation, None)
    }

    fn begin_observed(
        &self,
        reference: ProtocolRef,
        operation: Operation,
        observation: Option<RequestObservation>,
    ) -> NativeFuture<'_, Option<Box<dyn CaptureExchange>>> {
        Box::pin(async move {
            ensure!(
                reference.protocol() == self.protocol.as_str(),
                "native capture reference changed protocol"
            );
            if self.state.access_decision(operation) == AccessDecision::Reject {
                self.state
                    .record_readonly_rejection(
                        self.protocol.as_str(),
                        operation,
                        "native_request",
                        self.info.client_addr.clone(),
                        Some(traffic_protocol::observation::format_endpoint(
                            &self.info.endpoint.host,
                            self.info.endpoint.port,
                        )),
                        "native request is rejected by the recording access policy",
                    )
                    .await;
                return Ok(None);
            }
            let targets = self
                .state
                .inner
                .active_cases
                .targets_for_observed_start(reference.clone(), observation);
            ensure!(
                targets.capture.is_some(),
                "recording capture admission is closed"
            );
            Ok(Some(Box::new(Exchange {
                state: self.state.clone(),
                protocol: self.protocol,
                reference,
                targets,
            }) as Box<dyn CaptureExchange>))
        })
    }

    fn omit_builtin_maintenance(&self, operation: Operation) -> bool {
        self.state.session_events()
            && self.state.access_decision(operation) == AccessDecision::Allow
    }

    fn builtin_maintenance_failed(&self, name: &'static str) {
        self.state.fail_session_recording(format_args!(
            "{} builtin {name} did not complete with a canonical reply",
            self.protocol.as_str()
        ));
    }

    fn observe(&self, event: CaptureSnapshot) -> NativeFuture<'_, ()> {
        Box::pin(async move {
            self.validate(&event)?;
            self.state
                .enqueue_capture(event, self.state.capture_dependency_targets(), None, false)
        })
    }
}

struct Exchange {
    state: AppState,
    protocol: DependencyProtocol,
    reference: ProtocolRef,
    targets: DependencyTargets,
}

pub struct Output(pub super::ledger::OutputReservation);
impl CaptureOutput for Output {
    fn commit(self: Box<Self>) {
        self.0.commit();
    }
}

struct StagedOutput {
    receipt: Option<super::ledger::OutputReservation>,
    capture: super::ledger::CaptureReservation,
}

impl CaptureOutput for StagedOutput {
    fn commit(mut self: Box<Self>) {
        if let Some(receipt) = self.receipt.take() {
            receipt.commit();
        }
    }

    fn cancel_unwritten_notification(mut self: Box<Self>) -> Result<()> {
        self.capture.cancel_unwritten_notification()?;
        drop(self.receipt.take());
        Ok(())
    }
}

impl Drop for StagedOutput {
    fn drop(&mut self) {
        if self.receipt.is_some() {
            self.capture.delivery_failed();
        }
    }
}

impl CaptureExchange for Exchange {
    fn dependency_id(&self) -> Option<u64> {
        self.targets
            .capture
            .as_ref()
            .map(|capture| capture.dependency_id())
    }

    fn prepare_output(
        &self,
        output: traffic_model::trace::OutputKind,
    ) -> Result<Box<dyn CaptureOutput>> {
        let reservation = self
            .targets
            .prepare_output(output)
            .context("native response has no active capture reservation")?;
        Ok(Box::new(Output(reservation)))
    }

    fn supports_staged_output(&self) -> bool {
        self.state.session_events()
    }

    fn stage_output(
        self: Box<Self>,
        event: CaptureSnapshot,
        output: traffic_model::trace::OutputKind,
    ) -> NativeFuture<'static, Box<dyn CaptureOutput>> {
        Box::pin(async move {
            anyhow::ensure!(
                self.supports_staged_output(),
                "staged output requires Session capture"
            );
            let capture = self
                .targets
                .capture
                .clone()
                .context("staged output has no capture")?;
            self.complete(event).await?;
            let receipt = capture
                .prepare_output(output)
                .context("staged output has no receipt")?;
            Ok(Box::new(StagedOutput {
                receipt: Some(receipt),
                capture,
            }) as Box<dyn CaptureOutput>)
        })
    }

    fn complete(self: Box<Self>, event: CaptureSnapshot) -> NativeFuture<'static, ()> {
        Box::pin(async move {
            ensure!(
                event.facts().reference == self.reference,
                "native capture completed a different request"
            );
            ensure!(
                self.state
                    .dependency_providers()
                    .event_provider(event.payload())
                    .is_some_and(|entry| entry.kind == self.protocol),
                "native capture event has a different registered owner"
            );
            let event = if let Some(capture) = self.targets.capture.as_ref() {
                event.with_recording_identity(capture.exchange_id())?
            } else {
                event
            };
            self.state
                .inner
                .active_cases
                .observe_async_capture(&event, &self.targets);
            self.state
                .inner
                .active_cases
                .observe_capture_tail_event(&event, &self.targets);
            self.state.enqueue_capture(event, self.targets, None, false)
        })
    }
}
