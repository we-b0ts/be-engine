//! Request admission and delivery creation for an established connection.
use super::*;

impl<P: ReplayProtocolSet> Host<P> {
    pub(super) async fn wait_for_prepared_frontier(&self) -> Result<()> {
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

    pub(super) fn session_owner(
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

    pub(super) fn execute_required(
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

    pub(super) async fn execute_request(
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
        let has_control = request_session
            .as_ref()
            .is_some_and(|s| s.control.is_some());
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
        let (reference, session_step, control) = {
            let state = self.state.lock().await;
            let exchange = &state.native.core.exchanges[matched.index];
            (
                exchange.native.reference.clone(),
                exchange.session_step.clone(),
                match &exchange.native.input {
                    traffic_protocol::connection::RecordedInput::Request(req) if has_control => {
                        Some(req.clone())
                    }
                    _ => None,
                },
            )
        };
        Ok(Some(Box::new(Delivery {
            control,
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
