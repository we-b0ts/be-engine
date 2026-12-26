//! Native drivers submit requests while the host owns matching and actual delivery.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use traffic_protocol::{
    connection::{
        ConnectionInfo, ConnectionIo, NativeFuture, RejectedCommand, ReplaySessionStep,
        RequestHost, RequestSession, ResponseDelivery, ResponseFramer,
    },
    message::ProtocolMessage,
};

use tracing::Instrument;
use traffic_replay::fifo::{FifoConnection, FifoRequest};

mod autocommit;
mod early_reply;
mod execution;
mod message_batch;
mod statement_metadata;

pub(crate) async fn handle_connection<P: ReplayProtocolSet>(
    stream: TcpStream,
    peer: SocketAddr,
    target: ReplayTarget,
    state: Arc<Mutex<RuntimeState<P>>>,
) -> Result<()> {
    let connection_protocol = target.protocol.id();
    let original = std::net::SocketAddrV4::new(target.fake_ip, target.port);
    let endpoint = Endpoint {
        host: target.host,
        port: target.port,
    };
    let (
        protocol,
        session,
        event_session,
        fifo,
        request_projection,
        bindings,
        arrivals,
        shared,
        direct,
    ) = {
        let mut state = state.lock().await;
        let shared = state
            .provider_states
            .entry((connection_protocol, endpoint.clone()))
            .or_default()
            .clone();
        let entry = state.providers.connection_provider(connection_protocol)?;
        let session = entry
            .provider
            .native_protocol()
            .context("registered dependency has no native connection capability")?
            .server_session(ConnectionInfo {
                endpoint: endpoint.clone(),
                client_addr: Some(peer.to_string()),
                upstream_addr: None,
                max_frame_bytes: traffic_contract::MAX_VALUE_BYTES,
            })?;
        (
            entry.kind.id(),
            session,
            state.session_events.is_some(),
            state
                .session_events
                .as_ref()
                .filter(|s| s.runtime.is_streaming())
                .map(|s| FifoConnection::new(s.runtime.clone())),
            state.native.event_session_request_projection(),
            state.native.core.sessions.clone(),
            request::Arrivals::streaming(&state),
            shared,
            state
                .session_events
                .as_ref()
                .and_then(|s| s.missing_http.target(original))
                .filter(|target| {
                    target.protocol.id() == connection_protocol && target.host == endpoint.host
                })
                .map(|_| original),
        )
    };
    let host = Arc::new(Host {
        direct,
        state,
        protocol,
        endpoint,
        event_session,
        fifo,
        request_projection,
        arrivals,
        shared,
        reported: Arc::new(AtomicBool::new(false)),
        delivered: Default::default(),
        session: Uuid::new_v4(),
        bindings,
    });
    let result = session.run(Box::new(stream), host.clone()).await;
    if let Err(error) = &result
        && !host.reported.swap(true, Ordering::AcqRel)
    {
        let mut state = host.state.lock().await;
        if state.finalized_at.is_none() && !state.managed_acceptance_ended() {
            let mut reason = error.to_string();
            let RuntimeState {
                session_events,
                native,
                ..
            } = &mut *state;
            if let Some(session) = session_events {
                if let Some(expected) = session.runtime.expected() {
                    reason = format!(
                        "Replay waiting at Source seq {}: {reason}",
                        expected.sequence
                    );
                }
                session.fail_request(native, None, None, None, &reason, None);
            }
            let case = state.active_case_id.clone();
            state.native.record_failure(
                protocol,
                &host.endpoint,
                case,
                (None, None),
                &reason,
                Default::default(),
            );
        }
    }
    result
}

#[derive(Clone)]
struct DeliveredAnchor {
    started: tokio::time::Instant,
    lane: Option<String>,
    owner: request::SessionOwner,
}

pub(super) struct Host<P: ReplayProtocolSet> {
    direct: Option<std::net::SocketAddrV4>,
    state: Arc<Mutex<RuntimeState<P>>>,
    session: Uuid,
    bindings: traffic_replay::exchange::SessionBindings,
    protocol: ProtocolId,
    endpoint: Endpoint,
    event_session: bool,
    fifo: Option<Arc<FifoConnection>>,
    request_projection: Option<Arc<dyn crate::replay::policy::ValueRuleHost>>,
    arrivals: Option<request::Arrivals>,
    shared: Arc<traffic_protocol::connection::ProviderState>,
    reported: Arc<AtomicBool>,
    delivered: Arc<
        std::sync::Mutex<
            std::collections::BTreeMap<traffic_model::recording::ProtocolRef, DeliveredAnchor>,
        >,
    >,
}

impl<P: ReplayProtocolSet> Drop for Host<P> {
    fn drop(&mut self) {
        // Task cancellation also ends the physical session, even when the
        // native driver cannot return through its ordinary connection exit.
        self.bindings.release(self.session);
    }
}

impl<P: ReplayProtocolSet> RequestHost for Host<P> {
    fn direct_http<'a>(
        &'a self,
        req: traffic_protocol::connection::DirectHttpRequest<'a>,
    ) -> Option<NativeFuture<'a, traffic_protocol::connection::DerivedHttpResponse>> {
        let address = self.direct?;
        Some(Box::pin(async move {
            let mut state = self.state.lock().await;
            let session = state
                .session_events
                .as_mut()
                .context("missing HTTP session")?;
            let progress = session.runtime.progress();
            session.missing_http.claim(
                address,
                req,
                progress
                    .last_sequence
                    .context("no previous dependency for missing HTTP request")?,
            )
        }))
    }

    fn provider_state(&self) -> Option<&traffic_protocol::connection::ProviderState> {
        Some(&self.shared)
    }
    fn try_execute_cached_observation(
        &self,
        message: Arc<dyn ProtocolMessage>,
        session: RequestSession,
        prior_connection: Option<uuid::Uuid>,
    ) -> NativeFuture<'_, Option<Box<dyn ResponseDelivery>>> {
        Box::pin(self.execute_request(
            message,
            None,
            Some(session),
            request::RequestAdmission::CachedObservation(prior_connection),
            None,
        ))
    }
    fn release_session(&self) {
        self.bindings.release(self.session);
    }

    fn try_write_message_batch<'a>(
        &'a self,
        anchors: &'a [traffic_model::recording::ProtocolRef],
        io: &'a mut dyn traffic_protocol::connection::OutputIo,
        framer: &'a mut dyn traffic_protocol::connection::MessageBatchFramer,
    ) -> NativeFuture<'a, bool> {
        Box::pin(self.write_message_batch(anchors, io, framer))
    }

    fn reject_command<'a>(
        &'a self,
        command: RejectedCommand<'a>,
        session: RequestSession,
    ) -> NativeFuture<'a, String> {
        Box::pin(async move {
            let observed = Utc::now();
            let mut state = self.state.lock().await;
            if state.finalized_at.is_some() || state.managed_acceptance_ended() {
                return Ok(command.reason(None));
            }
            let scope = state.observation_scope();
            let case = scope.case.as_deref();
            let expected = self.session_owner(Some(&session)).ok().and_then(|owner| {
                state
                    .native
                    .core
                    .expected_request(self.protocol, &self.endpoint, case, &session)
                    .filter(|exchange| {
                        owner.as_ref().is_none_or(|owner| {
                            owner
                                .epoch
                                .is_none_or(|epoch| epoch == state.admission_epoch)
                                && owner.scope == exchange.source.source
                                && owner.case == exchange.source.case_id
                        })
                    })
            });
            let capture = expected.and_then(|exchange| exchange.source.capture.as_ref());
            let expected_command = expected
                .and_then(|exchange| exchange.native.request())
                .and_then(ProtocolMessage::command_name);
            let reason = command.reason(expected_command);
            let diagnostics = diagnosis::CandidateDiagnostics {
                command_mismatch: Some(diagnosis::CommandMismatch {
                    expected: expected_command.map(str::to_owned),
                    received: command.received.to_owned(),
                    source_dependency_sequence: capture.map(|capture| capture.sequence),
                    source_reference: expected.map(|exchange| exchange.native.reference.clone()),
                    source_exchange_id: capture.map(|capture| capture.exchange_id),
                }),
                ..Default::default()
            };
            let event = state.native.order.reserve(case);
            let id = Uuid::new_v4();
            let retention = state.target_observations.record(
                id,
                &scope,
                None,
                self.protocol.as_str(),
                observed,
                &command.observation,
            );
            let observation = state.target_observations.retained(&retention).then_some(id);
            let RuntimeState {
                session_events,
                native,
                ..
            } = &mut *state;
            if let Some(session) = session_events {
                let rejected = crate::replay::session::RejectedArrival::command(
                    id,
                    observation.is_some(),
                    self.protocol,
                    &self.endpoint,
                    command.received,
                );
                session.fail_request(native, Some(rejected), None, observation, &reason, None);
            }
            state.native.record_failure(
                self.protocol,
                &self.endpoint,
                scope.case,
                (Some(event), observation),
                &reason,
                diagnostics,
            );
            self.reported.store(true, Ordering::Release);
            Ok(reason)
        })
    }

    fn execute_bound(
        &self,
        message: Arc<dyn ProtocolMessage>,
        after: Option<traffic_model::recording::ProtocolRef>,
    ) -> NativeFuture<'_, Box<dyn ResponseDelivery>> {
        self.execute_required(message, Some(after), None, None)
    }
    fn execute_in_session(
        &self,
        message: Arc<dyn ProtocolMessage>,
        session: RequestSession,
    ) -> NativeFuture<'_, Box<dyn ResponseDelivery>> {
        self.execute_required(message, None, Some(session), None)
    }
    fn try_execute_session_control(
        &self,
        message: Arc<dyn ProtocolMessage>,
        session: RequestSession,
        wait_for_later_match: bool,
    ) -> NativeFuture<'_, Option<Box<dyn ResponseDelivery>>> {
        let admission = if self.event_session {
            // Retained Source controls can match in order. Otherwise an
            // unbound, safe native control can update the local connection.
            request::RequestAdmission::SessionControl {
                wait_for_later_match,
            }
        } else {
            request::RequestAdmission::LegacyControl
        };
        Box::pin(self.execute_request(message, None, Some(session), admission, None))
    }

    fn try_execute_proven_session_control(
        &self,
        message: Arc<dyn ProtocolMessage>,
        session: RequestSession,
    ) -> NativeFuture<'_, Option<Box<dyn ResponseDelivery>>> {
        Box::pin(self.execute_request(
            message,
            None,
            Some(session),
            request::RequestAdmission::ProvenSessionControl,
            None,
        ))
    }

    fn complete_autocommit(
        &self,
        request: Arc<dyn ProtocolMessage>,
        after: traffic_model::recording::ProtocolRef,
    ) -> NativeFuture<'_, ()> {
        Box::pin(self.cover_autocommit_commit(request, after))
    }

    fn event_session(&self) -> bool {
        self.event_session
    }

    fn can_defer_transaction_start<'a>(
        &'a self,
        request: &'a dyn ProtocolMessage,
    ) -> NativeFuture<'a, bool> {
        Box::pin(async move {
            self.wait_for_prepared_frontier().await?;
            let state = self.state.lock().await;
            let head = state
                .session_events
                .as_ref()
                .and_then(|session| session.runtime.expected());
            Ok(head.is_some_and(|head| {
                state.native.core.can_defer_transaction_start(
                    self.protocol,
                    &self.endpoint,
                    request,
                    head,
                )
            }))
        })
    }

    fn statement_metadata<'a>(
        &'a self,
        template: &'a dyn ProtocolMessage,
        session: &'a RequestSession,
        wire_bytes: usize,
    ) -> NativeFuture<'a, Option<Arc<dyn traffic_protocol::message::MessageEncoder>>> {
        Box::pin(self.wait_statement_metadata(template, session, wire_bytes))
    }

    fn try_execute_driver_observation(
        &self,
        message: Arc<dyn ProtocolMessage>,
        session: RequestSession,
    ) -> NativeFuture<'_, Option<Box<dyn ResponseDelivery>>> {
        Box::pin(self.execute_request(
            message,
            None,
            Some(session),
            request::RequestAdmission::DriverObservation,
            None,
        ))
    }
    fn forget_anchor(&self, reference: &traffic_model::recording::ProtocolRef) {
        self.delivered
            .lock()
            .expect("native delivery anchors")
            .remove(reference);
    }
    fn next_message(
        &self,
        anchors: Vec<traffic_model::recording::ProtocolRef>,
    ) -> NativeFuture<'_, Box<dyn ResponseDelivery>> {
        Box::pin(async move {
            ensure!(
                !anchors.is_empty() && anchors.len() <= 256,
                "native message anchor budget exceeded"
            );
            let mut messages = None;
            loop {
                let (changed, mut sequence) = {
                    let mut state = self.state.lock().await;
                    ensure!(
                        state.finalized_at.is_none() && !state.target_session_stopped,
                        "Replay session stopped before native message delivery"
                    );
                    let session = state.session_events.as_ref();
                    let fallback = session.is_none().then(|| {
                        let lifecycle = &state.native.core.lifecycle;
                        (lifecycle.subscribe(), lifecycle.sequence.subscriptions())
                    });
                    let delivered = self.delivered.lock().expect("native delivery anchors");
                    ensure!(
                        anchors.iter().all(|anchor| delivered.contains_key(anchor)),
                        "native emission anchor has no successful delivery on this connection"
                    );
                    let select = || {
                        if state.async_case_quiescing() {
                            return None;
                        }
                        state.native.core.select_message(
                            self.protocol,
                            &self.endpoint,
                            state.active_case_id.as_deref(),
                            &anchors,
                        )
                    };
                    let mut selected = select();
                    if selected.is_none()
                        && let Some(session) = session
                    {
                        let runtime = &session.runtime;
                        if messages.is_none() {
                            messages = Some(runtime.subscribe_messages());
                            // A wire receipt can advance the sequence without holding
                            // ReplayState. Recheck once the message watch is attached.
                            selected = select();
                        }
                        ensure!(!runtime.failed(), "Replay sequence was aborted");
                    }
                    if let Some(index) = selected {
                        let traffic_protocol::connection::RecordedInput::Emission {
                            after,
                            offset,
                            ..
                        } = &state.native.core.exchanges[index].native.input
                        else {
                            unreachable!("native emission")
                        };
                        let started = delivered[after]
                            .started
                            .checked_add(*offset)
                            .context("native message clock overflow")?;
                        let case = state.native.core.exchanges[index].source.case_id.clone();
                        let run_owned = state.native.core.exchanges[index]
                            .source
                            .source
                            .is_run_owned();
                        let ticket = state.native.core.claim(index)?;
                        let guard = ticket.guard();
                        let matched = request::Matched {
                            index,
                            ticket,
                            observed: Utc::now(),
                            delay: Default::default(),
                            case,
                            epoch: state.admission_epoch,
                            run_owned,
                            storage: Default::default(),
                            read_reply: Default::default(),
                            fifo: None,
                        };
                        return Ok(Box::new(Delivery {
                            control: None,
                            ready_to_write: false,
                            retain_anchor: false,
                            session_step: None,
                            reference: state.native.core.exchanges[index].native.reference.clone(),
                            matched,
                            started,
                            state: self.state.clone(),
                            protocol: self.protocol,
                            endpoint: self.endpoint.clone(),
                            reported: self.reported.clone(),
                            _guard: guard,
                            delivered: self.delivered.clone(),
                        }) as Box<dyn ResponseDelivery>);
                    }
                    fallback.unwrap_or_else(|| {
                        (state.native.core.lifecycle.subscribe_control(), Vec::new())
                    })
                };
                if let Some(messages) = &mut messages {
                    tokio::select! {
                        _ = changed.changed() => {},
                        result = messages.changed() => { result?; }
                    }
                    continue;
                }
                use futures_util::{StreamExt, stream::FuturesUnordered};
                let mut changes: FuturesUnordered<_> = sequence
                    .iter_mut()
                    .map(|receiver| receiver.changed())
                    .collect();
                tokio::select! {
                    _ = changed.changed() => {},
                    _ = changes.next(), if !changes.is_empty() => {},
                }
            }
        })
    }

    fn begin_input(&self) -> NativeFuture<'_, Box<dyn traffic_protocol::connection::RequestInput>> {
        Box::pin(async move {
            let state = self.state.lock().await;
            ensure!(
                state.finalized_at.is_none() && !state.managed_acceptance_ended(),
                "Replay session is already finalized"
            );
            Ok(
                Box::new(state.native.inputs.begin(state.active_case_id.clone()))
                    as Box<dyn traffic_protocol::connection::RequestInput>,
            )
        })
    }
    fn accept_tls(
        &self,
        io: Box<dyn ConnectionIo>,
        alpn: Vec<Vec<u8>>,
    ) -> NativeFuture<'_, Box<dyn ConnectionIo>> {
        Box::pin(async move {
            let tls = self
                .state
                .lock()
                .await
                .native
                .tls
                .clone()
                .context("native server TLS is unavailable")?;
            tls.accept(io, self.endpoint.host.clone(), alpn).await
        })
    }
    fn execute(
        &self,
        message: Arc<dyn ProtocolMessage>,
    ) -> NativeFuture<'_, Box<dyn ResponseDelivery>> {
        self.execute_required(message, None, None, None)
    }

    fn execute_fifo(
        &self,
        message: Arc<dyn ProtocolMessage>,
    ) -> NativeFuture<'_, Box<dyn ResponseDelivery>> {
        let observed = Utc::now();
        let arrival = Arrival {
            observed,
            fifo: self
                .fifo
                .as_ref()
                .map(|wire| wire.decoded_request(message.clone(), observed.into())),
        };
        self.execute_required(message, None, None, Some(arrival))
    }

    fn execute_observed(
        &self,
        message: Arc<dyn ProtocolMessage>,
        observed: chrono::DateTime<Utc>,
    ) -> NativeFuture<'_, Box<dyn ResponseDelivery>> {
        self.execute_required(
            message,
            None,
            None,
            Some(Arrival {
                observed,
                fifo: None,
            }),
        )
    }
}

struct Arrival {
    observed: chrono::DateTime<Utc>,
    fifo: Option<FifoRequest>,
}

struct Delivery<P: ReplayProtocolSet> {
    control: Option<Arc<dyn ProtocolMessage>>,
    ready_to_write: bool,
    retain_anchor: bool,
    session_step: Option<ReplaySessionStep>,
    reference: traffic_model::recording::ProtocolRef,
    matched: request::Matched,
    started: tokio::time::Instant,
    state: Arc<Mutex<RuntimeState<P>>>,
    protocol: ProtocolId,
    endpoint: Endpoint,
    reported: Arc<AtomicBool>,
    _guard: admission::DeliveryGuard,
    delivered: Arc<
        std::sync::Mutex<
            std::collections::BTreeMap<traffic_model::recording::ProtocolRef, DeliveredAnchor>,
        >,
    >,
}

impl<P: ReplayProtocolSet> Delivery<P> {
    fn ensure_owner_active(&self, state: &RuntimeState<P>) -> Result<()> {
        let matched = &self.matched;
        ensure!(
            state.finalized_at.is_none()
                && !state.target_session_stopped
                && (matched.run_owned
                    || state.admission_epoch == matched.epoch
                        && state.active_case_id == matched.case
                        && !state.async_case_quiescing()
                        && matched
                            .case
                            .as_ref()
                            .is_none_or(|case| !state.target_stop_prepared.contains(case))),
            "native response owner stopped before delivery"
        );
        Ok(())
    }

    async fn wait_ready(&self) -> Result<()> {
        self.wait_sequence_reply().await?;
        loop {
            let (changed, due) = {
                let state = self.state.lock().await;
                self.ensure_owner_active(&state)?;
                let due = self
                    .started
                    .checked_add(self.matched.delay)
                    .context("native delivery clock overflow")?;
                if state.stream_timing == Some(ReplayStreamTiming::Fast)
                    || tokio::time::Instant::now() >= due
                {
                    return Ok(());
                }
                (state.native.core.lifecycle.subscribe(), due)
            };
            tokio::select! {
                _ = tokio::time::sleep_until(due) => {},
                _ = changed.changed() => {},
            }
        }
    }
}

impl<P: ReplayProtocolSet> ResponseDelivery for Delivery<P> {
    fn ready(&mut self) -> NativeFuture<'_, ()> {
        Box::pin(async move {
            self.wait_ready().await?;
            self.ready_to_write = true;
            Ok(())
        })
    }
    fn retain_as_anchor(&mut self) {
        self.retain_anchor = true;
    }
    fn reference(&self) -> Option<traffic_model::recording::ProtocolRef> {
        Some(self.reference.clone())
    }
    fn selected_control(&self) -> Option<&dyn ProtocolMessage> {
        self.control.as_deref()
    }
    fn session_step(&self) -> Option<&ReplaySessionStep> {
        self.session_step.as_ref()
    }

    fn write<'a>(
        mut self: Box<Self>,
        io: &'a mut dyn traffic_protocol::connection::OutputIo,
        framer: &'a mut dyn ResponseFramer,
    ) -> NativeFuture<'a, ()> {
        Box::pin(async move {
            let mut response_preparation_failed = false;
            let result = async {
                if self.ready_to_write {
                    // The writer already reserved the first boundary. Check
                    // for abort before reading or applying response rules.
                    ensure!(
                        self.matched
                            .ticket
                            .sequence()
                            .is_none_or(|sequence| !sequence.sequence_failed()),
                        "sequence delivery is already finished or failed"
                    );
                } else {
                    self.wait_ready().await?;
                }
                let storage = std::mem::take(&mut self.matched.storage);
                let matched = &self.matched;
                let (response, prefetch) = {
                    let state = self.state.lock().await;
                    self.ensure_owner_active(&state)?;
                    let response = state.native.core.exchanges[matched.index]
                        .native
                        .response
                        .clone();
                    let prefetch = state
                        .session_events
                        .as_ref()
                        .and_then(|session| session.prefetch.clone());
                    (response, prefetch)
                };
                let mut prefetched = match &prefetch {
                    Some(prefetch) if response.stored().is_some() => {
                        prefetch.take(matched.index).await?
                    }
                    _ => None,
                };
                let loaded = if prefetched.is_none() && response.stored().is_some() {
                    Some(
                        tokio::task::spawn_blocking(move || {
                            response.stored().expect("stored response").load()
                        })
                        .await
                        .context("Source response read failed")??,
                    )
                } else {
                    None
                };
                let mut deadline = None;
                let (response, used_prefetched_packet) = loop {
                    let state = self.state.lock().await;
                    self.ensure_owner_active(&state)?;
                    if let Some(wait) = state.native.wait_for_storage_delivery(&storage)? {
                        drop(state);
                        let deadline = *deadline.get_or_insert_with(|| {
                            tokio::time::Instant::now() + std::time::Duration::from_secs(30)
                        });
                        ensure!(
                            wait.wait(deadline).await != traffic_replay::WaitOutcome::Deadline,
                            "Redis read timed out waiting for write delivery"
                        );
                        continue;
                    }
                    let rendered = state
                        .native
                        .render_ready_response(
                            matched.index,
                            matched.observed,
                            prefetched.as_mut(),
                            loaded.as_deref(),
                            &storage,
                        )
                        .await;
                    break rendered.inspect_err(|_| response_preparation_failed = true)?;
                };
                if used_prefetched_packet && let Some(prefetch) = &prefetch {
                    prefetch.record_prefetched_packet_use();
                }
                let request::ResponsePlan {
                    output: response,
                    mut comparison,
                    identity,
                    storage_receipt,
                } = response;
                let sequence = matched.ticket.sequence();
                let response = if sequence.is_some_and(|s| {
                    s.reserved_kind() == Some(traffic_replay::EventKind::ResponseHeaders)
                }) {
                    framer.prepare_streamed_output(response)
                } else {
                    framer.prepare_output(response)
                }
                .inspect_err(|_| response_preparation_failed = true)?;
                let mut output = traffic_protocol::output::FramedOutput::new(response, framer);
                let reserve_tail = sequence
                    .filter(|sequence| {
                        matched.read_reply.after_stall && sequence.can_resume_stalled_reply()
                    })
                    .map(|sequence| {
                        let (delivery, storage) = (&*self, &storage);
                        move |parts| delivery.reserve_early_reply(sequence, storage, Some(parts))
                    });
                traffic_replay::output::deliver_with_stall_recovery(
                    io,
                    &mut output,
                    sequence,
                    reserve_tail,
                )
                .await?;
                let completed_at = tokio::time::Instant::now();
                let mut state = self.state.lock().await;
                ensure!(
                    !state.managed_acceptance_ended(),
                    "Source session stopped during delivery"
                );
                // Keep terminal sequence progress and its admission-visible receipt
                // under the same lock a waiting request uses to select its event.
                matched.ticket.try_publish_wire()?;
                let contracts = state.native.contracts.clone();
                comparison.inferences.scope(
                    None,
                    Some(self.protocol.as_str()),
                    state.native.recorded_sequence(matched.index),
                );
                match state
                    .native
                    .core
                    .finish(matched.index, &matched.ticket, || {
                        contracts.commit_comparison(comparison, identity)
                    }) {
                    admission::Finish::Committed(()) => {
                        state.native.publish_storage_delivery(
                            matched.index,
                            storage,
                            storage_receipt,
                            completed_at,
                        );
                        state.native.publish_delivery(matched.index, self.protocol);
                        let reference =
                            &state.native.core.exchanges[matched.index].native.reference;
                        if self.retain_anchor {
                            self.delivered
                                .lock()
                                .expect("native delivery anchors")
                                .insert(
                                    reference.clone(),
                                    DeliveredAnchor {
                                        started: completed_at,
                                        lane: state.native.core.exchanges[matched.index]
                                            .native
                                            .lane
                                            .clone(),
                                        owner: request::SessionOwner {
                                            predecessor: state.native.core.exchanges[matched.index]
                                                .native
                                                .request()
                                                .and_then(|m| m.request_observation())
                                                .copied(),
                                            scope: state.native.core.exchanges[matched.index]
                                                .source
                                                .source,
                                            case: state.native.core.exchanges[matched.index]
                                                .source
                                                .case_id
                                                .clone(),
                                            epoch: (!matched.run_owned).then_some(matched.epoch),
                                        },
                                    },
                                );
                        }
                        Ok(())
                    }
                    admission::Finish::Failed(error) => Err(error),
                    admission::Finish::Unchanged => {
                        Err(anyhow!("native response did not commit its delivery"))
                    }
                }
            }
            .await;
            if let Err(error) = &result {
                let matched = &self.matched;
                self.reported.store(true, Ordering::Release);
                let reason = error.to_string();
                let mut state = self.state.lock().await;
                if state.finalized_at.is_none() && !state.managed_acceptance_ended() {
                    let source_sequence = state.native.recorded_sequence(matched.index);
                    if let Some(session) = &mut state.session_events {
                        if response_preparation_failed {
                            session.fail_engine(source_sequence, &reason);
                        } else {
                            session.fail(source_sequence, None, &reason);
                        }
                    }
                    state.native.core.fail(matched.index, &matched.ticket);
                    state.native.record_failure(
                        self.protocol,
                        &self.endpoint,
                        matched.case.clone(),
                        (None, None),
                        &reason,
                        Default::default(),
                    );
                }
            }
            result
        })
    }
}
