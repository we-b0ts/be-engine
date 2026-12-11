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
mod message_batch;
mod statement_metadata;

pub(crate) async fn handle_connection<P: ReplayProtocolSet>(
    stream: TcpStream,
    peer: SocketAddr,
    target: ReplayTarget,
    state: Arc<Mutex<RuntimeState<P>>>,
) -> Result<()> {
    let connection_protocol = target.protocol.id();
    let endpoint = Endpoint {
        host: target.host,
        port: target.port,
    };
    let (protocol, session, event_session, fifo, request_projection, bindings, arrivals) = {
        let state = state.lock().await;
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
        )
    };
    let host = Arc::new(Host {
        state,
        protocol,
        endpoint,
        event_session,
        fifo,
        request_projection,
        arrivals,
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
            if let Some(session) = &mut state.session_events {
                if let Some(expected) = session.runtime.expected() {
                    reason = format!(
                        "Replay waiting at Source seq {}: {reason}",
                        expected.sequence
                    );
                }
                session.fail(None, None, &reason);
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
    state: Arc<Mutex<RuntimeState<P>>>,
    session: Uuid,
    bindings: traffic_replay::exchange::SessionBindings,
    protocol: ProtocolId,
    endpoint: Endpoint,
    event_session: bool,
    fifo: Option<Arc<FifoConnection>>,
    request_projection: Option<Arc<dyn crate::replay::policy::ValueRuleHost>>,
    arrivals: Option<request::Arrivals>,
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
            let case = state.active_case_id.clone();
            let expected = self.session_owner(Some(&session)).ok().and_then(|owner| {
                state
                    .native
                    .core
                    .expected_request(self.protocol, &self.endpoint, case.as_deref(), &session)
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
            let event = state.native.order.reserve(case.as_deref());
            let id = Uuid::new_v4();
            let retention = state.target_observations.record(
                id,
                case.as_deref(),
                None,
                self.protocol.as_str(),
                observed,
                &command.observation,
            );
            let observation = state.target_observations.retained(&retention).then_some(id);
            if let Some(session) = &mut state.session_events {
                session.fail(None, observation, &reason);
            }
            state.native.record_failure(
                self.protocol,
                &self.endpoint,
                case,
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

impl<P: ReplayProtocolSet> Host<P> {
    async fn wait_for_prepared_frontier(&self) -> Result<()> {
        let (runtime, timeout) = {
            let state = self.state.lock().await;
            let Some(session) = state
                .session_events
                .as_ref()
                .filter(|session| session.runtime.is_streaming())
            else {
                return Ok(());
            };
            (session.runtime.clone(), session.no_progress_timeout)
        };
        let mut changed = runtime.subscribe();
        tokio::time::timeout(timeout, async {
            loop {
                let progress = runtime.progress();
                ensure!(!progress.failed, "Source event Replay has stopped");
                if progress.expected.is_some() || progress.complete {
                    return Ok(());
                }
                changed
                    .changed()
                    .await
                    .context("Source event preparation stopped")?;
            }
        })
        .await
        .context("next Source event was not prepared before the Replay progress deadline")?
    }

    fn session_owner(
        &self,
        session: Option<&RequestSession>,
    ) -> Result<Option<request::SessionOwner>> {
        session
            .and_then(|session| session.after.as_ref())
            .map(|after| {
                self.delivered
                    .lock()
                    .expect("native delivery anchors")
                    .get(after)
                    .context("native transaction predecessor was not delivered on this connection")
                    .map(|anchor| anchor.owner.clone())
            })
            .transpose()
    }

    fn execute_required(
        &self,
        message: Arc<dyn ProtocolMessage>,
        binding: Option<Option<traffic_model::recording::ProtocolRef>>,
        request_session: Option<RequestSession>,
        arrival: Option<Arrival>,
    ) -> NativeFuture<'_, Box<dyn ResponseDelivery>> {
        Box::pin(async move {
            self.execute_request(
                message,
                binding,
                request_session,
                request::RequestAdmission::Required,
                arrival,
            )
            .await?
            .context("required native delivery missing")
        })
    }

    async fn execute_request(
        &self,
        message: Arc<dyn ProtocolMessage>,
        binding: Option<Option<traffic_model::recording::ProtocolRef>>,
        request_session: Option<RequestSession>,
        admission: request::RequestAdmission,
        arrival: Option<Arrival>,
    ) -> Result<Option<Box<dyn ResponseDelivery>>> {
        let started = tokio::time::Instant::now();
        let Arrival { observed, fifo } = arrival.unwrap_or_else(|| Arrival {
            observed: Utc::now(),
            fifo: None,
        });
        let message = if let Some(policy) = &self.request_projection {
            policy.native_request_projection(self.protocol, &self.endpoint, message, None)?
        } else {
            message
        };
        let projection = message.project()?;
        let bytes = projection
            .values
            .values()
            .try_fold(0_usize, |size, value| {
                size.checked_add(value.bytes.len())
                    .context("native request size overflow")
            })?;
        ensure!(
            bytes <= traffic_contract::MAX_VALUE_BYTES,
            "native request exceeds the value byte bound"
        );
        let lane = binding
            .as_ref()
            .and_then(|binding| binding.as_ref())
            .map(|reference| {
                self.delivered
                    .lock()
                    .expect("native delivery anchors")
                    .get(reference)
                    .and_then(|anchor| anchor.lane.clone())
                    .context(
                        "native session continuation has no successful delivery on this connection",
                    )
            })
            .transpose()?;
        let session_owner = self.session_owner(request_session.as_ref())?;
        let pending_bytes = projection.retained_bytes();
        let mut request = request::Request {
            protocol: self.protocol,
            endpoint: self.endpoint.clone(),
            message,
            projection: Some(Arc::new(projection)),
            evidence: None,
            session: binding.is_some().then_some(self.session),
            lane,
            request_session,
            session_owner,
            admission,
            observed,
            pending_bytes,
            diagnostics: Default::default(),
            fifo,
        };
        let connection = tracing::trace_span!(
            target: "traffic_replay_runtime::replay::native::request",
            "native_request",
            target_connection = %self.session
        );
        let matched = request::execute(
            &self.state,
            &mut request,
            self.arrivals.as_ref(),
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        )
        .instrument(connection)
        .await;
        let matched = match matched {
            Ok(matched) => matched,
            Err(error)
                if error.kind == request::RejectionKind::LocalControl
                    || admission.allows_local_response()
                        && error.kind == request::RejectionKind::NoMatch =>
            {
                return Ok(None);
            }
            Err(error) => {
                self.reported.store(true, Ordering::Release);
                return Err(error.into());
            }
        };
        let guard = matched.ticket.guard();
        let (reference, session_step) = {
            let state = self.state.lock().await;
            let exchange = &state.native.core.exchanges[matched.index];
            (
                exchange.native.reference.clone(),
                exchange.session_step.clone(),
            )
        };
        Ok(Some(Box::new(Delivery {
            ready_to_write: false,
            retain_anchor: false,
            session_step,
            reference,
            matched,
            started,
            state: self.state.clone(),
            protocol: self.protocol,
            endpoint: self.endpoint.clone(),
            reported: self.reported.clone(),
            _guard: guard,
            delivered: self.delivered.clone(),
        }) as Box<dyn ResponseDelivery>))
    }
}

struct Delivery<P: ReplayProtocolSet> {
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
                    let rendered = match &mut prefetched {
                        Some(prefetched) => state.native.render_prefetched_response(
                            matched.index,
                            matched.observed,
                            prefetched,
                            &storage,
                        ),
                        None => state
                            .native
                            .render_response(
                                matched.index,
                                matched.observed,
                                loaded.as_deref(),
                                &storage,
                            )
                            .map(|plan| (plan, false)),
                    };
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
                let response = framer
                    .prepare_output(response)
                    .inspect_err(|_| response_preparation_failed = true)?;
                let mut output = traffic_protocol::output::FramedOutput::new(response, framer);
                let sequence = matched.ticket.sequence();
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
