use super::*;
use crate::replay::session::pending_requests::PendingCandidate;
mod arbitration;
mod arrival;
pub(in crate::replay) use arrival::{Arrivals, execute};
pub(super) use traffic_engine_replay::replay::native::request::*;
use traffic_engine_replay::{
    replay::native::{Inventory, diagnosis},
    value_extensions::ValueRules,
};
use traffic_protocol::connection::{ReplaySessionStep, RequestSession};
use traffic_replay::exchange::{MatchContext, PreparedExchange, Selection};

fn check_request_owner(
    owner: Option<&SessionOwner>,
    exchange: &PreparedExchange<ValueRules>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        owner
            .is_none_or(|owner| owner.scope == exchange.source.source
                && owner.case == exchange.source.case_id),
        "native transaction continuation has a different Source owner"
    );
    Ok(())
}

fn match_context<'a>(
    request: &'a Request,
    native: &'a Inventory,
    active_case: Option<&'a str>,
) -> MatchContext<'a, ValueRules> {
    MatchContext {
        protocol: request.protocol,
        endpoint: &request.endpoint,
        active_case,
        request: request.message.as_ref(),
        request_projection: request.projection.as_deref(),
        session: request.session,
        lane: request.lane.as_deref(),
        request_session: request.request_session.as_ref(),
        metadata: native.contracts.metadata(),
    }
}

impl<P: ReplayProtocolSet> admission::request::DependencyRequestAdapter<RuntimeState<P>>
    for Request
{
    type Matched = Matched;
    type Error = Rejected;
    fn sequence_request_bytes(&self) -> Option<usize> {
        (self.admission != RequestAdmission::LegacyControl).then_some(self.pending_bytes)
    }
    fn observe_pending(
        &self,
        state: &RuntimeState<P>,
        observation: &mut admission::RequestAdmission,
    ) {
        if let Some(session) = &state.session_events
            && let (Some(index), Some(id)) = (observation.event_index, observation.observation_id)
        {
            let mut pending = session.pending_requests.track(
                index,
                id,
                self.protocol,
                &self.endpoint,
                observation.observation_retained,
                arbitration::candidate(self, observation.case.as_deref(), observation.epoch),
            );
            if let Some(result) = &self.diagnostics {
                pending.publish_comparisons(result);
            }
            arbitration::reserve_pending_read(state, self, observation, &mut pending);
            observation.pending = Some(pending);
        }
        if let Some(position) = &self.fifo {
            position.observed();
        }
    }
    fn sequence_retry_at(&self, error: &Rejected) -> Option<tokio::time::Instant> {
        if let RejectionKind::PreferRequest(at) = error.kind {
            at
        } else {
            None
        }
    }

    fn retry_stalled_read(&self, error: &Rejected) -> bool {
        self.admission == RequestAdmission::Required
            && error.kind == RejectionKind::NoMatch
            && self.session.is_none()
            && self.lane.is_none()
    }

    fn sequence_wait_allowed(&self, state: &RuntimeState<P>, error: &Rejected) -> bool {
        if matches!(
            self.admission,
            RequestAdmission::SessionControl {
                wait_for_later_match: false
            }
        ) && error.kind == RejectionKind::NoMatch
        {
            return false;
        }
        if matches!(error.kind, RejectionKind::PreferRequest(_)) {
            return true;
        }
        if matches!(
            error.kind,
            RejectionKind::UnverifiedSession | RejectionKind::LocalControl
        ) {
            return false;
        }
        let Some(session) = &state.session_events else {
            return true;
        };
        if session.runtime.is_streaming()
            && error.kind == RejectionKind::NoMatch
            && !self.admission.allows_local_response()
            && !session.runtime.complete()
        {
            // A valid concurrent request can precede preparation of its
            // Source slot. The finite request budget and progress deadline
            // still apply at the first unmet Source event.
            return true;
        }
        let Some(expected) = session.runtime.expected() else {
            return session.runtime.is_streaming() && !session.runtime.complete();
        };
        if matches!(self.admission, RequestAdmission::SessionControl { .. })
            && state.native.core.independent_request_at_head(
                self.protocol,
                &self.endpoint,
                self.message.as_ref(),
            )
        {
            // Waiting for a later control can block the earlier SQL that
            // this connection will issue after its local BEGIN or end.
            return false;
        }
        let context = match_context(self, &state.native, None);
        state
            .native
            .core
            .may_follow_session_head(&context, expected, |exchange| {
                state.native.clocks(exchange.index, self.observed, false)
            })
            .unwrap_or(false)
    }

    fn observe_once(&mut self, state: &mut RuntimeState<P>) -> admission::RequestAdmission {
        arrival::observe(self, state, None)
    }

    fn try_select(
        &mut self,
        state: &mut RuntimeState<P>,
        observation: &admission::RequestAdmission,
    ) -> Result<Matched, Rejected> {
        // Each retry observes a new frontier. Early exits must not retain
        // diagnostics from a previous selection.
        self.diagnostics = None;
        if let Some(reason) = observation.cancel_reason(state) {
            return Err(Rejected {
                reason: reason.into(),
                blocker: None,
                kind: RejectionKind::Other,
            });
        }
        if self
            .session_owner
            .as_ref()
            .and_then(|owner| owner.epoch)
            .is_some_and(|epoch| epoch != state.admission_epoch)
        {
            return Err(Rejected {
                reason: "native transaction crossed a Replay ownership boundary".into(),
                blocker: None,
                kind: RejectionKind::Other,
            });
        }
        let native = &state.native;
        if self.admission == RequestAdmission::Required
            && self.message.request_observation().is_none()
            // A concurrent Source application request at the frontier cannot
            // impose its metadata contract on another transaction's end.
            && !(self.session_owner.is_some() && self.message.ends_native_transaction())
            && let Some(expected) = state
                .session_events
                .as_ref()
                .and_then(|session| session.runtime.expected())
            && expected.kind == traffic_replay::EventKind::Request
            && let Some(source) = native.core.session_exchange(expected.dependency_sequence)
            && source.protocol == self.protocol
            && source.native.endpoint == self.endpoint
            && source.native.observation_scope().is_some()
        {
            return Err(Rejected {
                reason: format!(
                    "Target {} dependency request is missing Replay ownership metadata (case ID or process scope) at Source seq {}",
                    self.protocol, expected.sequence
                ),
                blocker: None,
                kind: RejectionKind::Other,
            });
        }
        let diagnostics = std::cell::RefCell::new(diagnosis::CandidateDiagnostics::default());
        let clocks = |exchange: &PreparedExchange<ValueRules>| {
            native.clocks(exchange.index, self.observed, false)
        };
        let validate = |exchange: &PreparedExchange<ValueRules>, comparison: &_| {
            check_request_owner(self.session_owner.as_ref(), exchange)?;
            preview_request_identity(native, exchange.index, comparison).map(|_| ())
        };
        let context = match_context(self, native, observation.case.as_deref());
        let observe = |exchange: &PreparedExchange<ValueRules>, comparison: &_| {
            diagnostics
                .borrow_mut()
                .observe(native, exchange, self, comparison);
            Ok(())
        };
        let ranked = state.session_events.is_some() && self.admission == RequestAdmission::Required;
        let ranked_identity = std::cell::RefCell::new(None);
        let selected = if ranked {
            native.core.select_ranked_request(
                context,
                clocks,
                |exchange, comparison| {
                    check_request_owner(self.session_owner.as_ref(), exchange)?;
                    let (decision, cost) =
                        rank_request_identity(native, exchange.index, comparison)?;
                    // The current Source request normally ranks first. Retain its
                    // decision while checking later alternatives.
                    let mut identity = ranked_identity.borrow_mut();
                    if identity.is_none() {
                        *identity = Some((exchange.index, decision));
                    }
                    Ok(cost)
                },
                observe,
            )
        } else {
            native
                .core
                .select_observed(context, clocks, validate, observe)
        };
        let diagnostics = diagnostics.into_inner();
        if !diagnostics.candidate_comparisons.is_empty() {
            let result = Arc::new(diagnostics);
            if let Some(pending) = &observation.pending {
                pending.publish_comparisons(&result);
            }
            self.diagnostics = Some(result);
        }
        let mut selected = selected?;
        // A mapped ID can change hash-set iteration order. Retry only a
        // rejected head, without creating aliases from the permutation.
        if ranked
            && matches!(selected, Selection::NotFound)
            && let Some(head) = state
                .session_events
                .as_ref()
                .and_then(|s| s.runtime.expected())
            && head.kind == traffic_replay::EventKind::Request
            && let Some(exchange) = native.core.session_exchange(head.dependency_sequence)
            && exchange.protocol == self.protocol
            && exchange.native.endpoint == self.endpoint
            && let Some(source) = exchange.native.request()
            && native
                .core
                .same_observation_owner(self.message.as_ref(), source)
        {
            let refs = std::cell::OnceCell::new();
            let resolve = |text: &str| {
                let refs = refs
                    .get_or_init(|| native.contracts.session_references())
                    .as_ref()?;
                let key = refs.key(&serde_json::Value::String(text.to_owned()))?;
                refs.target(&key).ok()??.as_str().map(str::to_owned)
            };
            if let Some(projection) = self.message.mapped_request_order(source, &resolve) {
                let mut context = match_context(self, native, observation.case.as_deref());
                context.request_projection = Some(&projection);
                selected = native
                    .core
                    .select(context, clocks, |candidate, comparison| {
                        anyhow::ensure!(
                            candidate.index == exchange.index,
                            "mapped order belongs to another request"
                        );
                        validate(candidate, comparison)
                    })?;
            }
        }
        let missing = || Rejected {
            reason: if state.session_events.is_some() {
                "no recorded native request matched the expected Source session event"
            } else {
                "no recorded native request matched the active Source scope"
            }
            .into(),
            blocker: None,
            kind: RejectionKind::NoMatch,
        };
        let (mut selected, early, later) = match selected {
            Selection::Matched(selected) => (*selected, None, None),
            Selection::PreferLater { current, later } => (*current, None, Some(later)),
            Selection::LaneBlocked { blocker, .. } => {
                return Err(Rejected {
                    reason: "recorded native connection predecessor has not reached its required barrier"
                        .into(),
                    blocker: Some(blocker),
                    kind: RejectionKind::Other,
                });
            }
            Selection::NotFound => {
                if let RequestAdmission::CachedObservation(prior_connection) = self.admission
                    && let Some(session) = self.request_session.as_ref()
                    && (session.after.is_some()
                        || (session.can_start
                            && !session.autocommit
                            && !session.implicit_start_pending))
                    && let Some(next) = native.core.expected_request(
                        self.protocol,
                        &self.endpoint,
                        observation.case.as_deref(),
                        session,
                    )
                    // An ordinary read may not anchor a transaction, but another
                    // concurrent connection cannot prove the SHOW was extra.
                    && schema_connection_matches(prior_connection, &next.native.reference)
                    && let Some(source) = next.native.request()
                    && check_request_owner(self.session_owner.as_ref(), next).is_ok()
                    // Bare transaction ends carry no metadata. Only the delivered
                    // predecessor on this connection can establish their owner.
                    && native.core.matches_observation_owner(self.message.as_ref(), source.request_observation().or_else(|| {
                        if !source.ends_native_transaction() { return None; }
                        self.session_owner.as_ref()?.predecessor.as_ref()
                    }))
                    && self.message.same_session_identity(source)
                    && self.message.can_reuse_before(source)
                {
                    return Err(Rejected {
                        reason: "extra observation covered by a prior delivery".into(),
                        blocker: None,
                        kind: RejectionKind::LocalControl,
                    });
                }
                if self.admission == RequestAdmission::ProvenSessionControl
                    && let Some(session) = self.request_session.as_ref()
                    && let Some(next) = native.core.expected_request(
                        self.protocol,
                        &self.endpoint,
                        observation.case.as_deref(),
                        session,
                    )
                    && next
                        .native
                        .request()
                        .is_some_and(|source| self.message.same_session_identity(source))
                    && let Some((prior, proof)) =
                        self.message.local_control_prelude(&next.native.reference)
                    && native.has_driver_prelude(&prior, proof)
                {
                    return Err(Rejected {
                        reason: "native driver control covered by its Source prelude".into(),
                        blocker: None,
                        kind: RejectionKind::LocalControl,
                    });
                }
                let early = state.session_events.as_ref().and_then(|session| {
                    (self.admission == RequestAdmission::Required)
                        .then(|| session.runtime.expected())
                        .flatten()
                });
                let found = early
                    .map(|head| {
                        if let Some(position) = &self.fifo {
                            if let Some(anchor) = position.predecessor_of() {
                                return native.core.select_fifo_predecessor(
                                    anchor,
                                    head,
                                    match_context(self, native, observation.case.as_deref()),
                                    clocks,
                                    validate,
                                );
                            }
                            if !position.is_front() {
                                return Ok(None);
                            }
                        } else if self.request_session.is_none()
                            && let Some(found) = native.core.select_early_read(
                                head,
                                match_context(self, native, observation.case.as_deref()),
                                clocks,
                                validate,
                            )?
                        {
                            return Ok(Some(found));
                        }
                        let found = native.core.select_concurrent_read(
                            head,
                            match_context(self, native, observation.case.as_deref()),
                            clocks,
                            validate,
                        )?;
                        if found.is_some() {
                            return Ok(found);
                        }
                        native.core.select_stalled_read(
                            head,
                            match_context(self, native, observation.case.as_deref()),
                            clocks,
                            validate,
                        )
                    })
                    .transpose()?
                    .flatten();
                let Some((selected, claim)) = found else {
                    return Err(missing());
                };
                (selected, Some(claim), None)
            }
            Selection::SessionUnverified => {
                return Err(Rejected {
                    reason: "recorded native transaction has incomplete Source continuity proof"
                        .into(),
                    blocker: None,
                    kind: RejectionKind::UnverifiedSession,
                });
            }
        };
        let index = selected.index;
        arbitration::check_pending_read_slot(state, observation, index)?;
        if ranked && early.is_none() && (selected.new_mappings > 0 || later.is_some()) {
            arbitration::admit(state, self, observation, &selected, later)?;
        }
        let recorded_sequence = native.recorded_sequence(index);
        selected
            .comparison
            .inferences
            .scope(None, Some(self.protocol.as_str()), recorded_sequence);
        let deferred_sequence = if selected.comparison.deferred_http_request_headers.is_empty() {
            None
        } else {
            Some(recorded_sequence.context("deferred HTTP headers require a Source sequence")?)
        };
        let request_identity = match ranked_identity.into_inner() {
            Some((candidate, decision)) if candidate == index && early.is_none() => decision,
            _ => identity(
                native.contracts.as_ref(),
                native,
                index,
                &selected.comparison,
            )?,
        };
        let delay = native.core.exchanges[index].native.response_delay;
        let run_owned = native.core.exchanges[index].source.source.is_run_owned();
        let storage = native.prepare_storage_delivery(index, self.message.as_ref());
        if early.is_some()
            && !native
                .wait_for_storage_delivery(&storage)
                .is_ok_and(|wait| wait.is_none())
        {
            return Err(missing());
        }
        let at_head = early.is_none();
        let early_at_seq = early.as_ref().map(|claim| claim.source_head());
        let ticket = match (early, self.session) {
            (Some(claim), _) => state
                .native
                .core
                .claim_early_reply(claim)?
                .ok_or_else(missing)?,
            (None, Some(owner)) => state.native.core.claim_bound(index, owner)?,
            (None, None) => state.native.core.claim(index)?,
        };
        let read_reply = match ticket.sequence() {
            Some(sequence) if ranked && at_head && sequence.can_resume_stalled_reply() => {
                state.native.core.exact_admitted_read(
                    &selected,
                    &match_context(self, &state.native, observation.case.as_deref()),
                    sequence.early_reply_possible(),
                )
            }
            _ => Default::default(),
        };
        // A managed Session can run without an authored replay policy. Its
        // strict native value host commits correspondences but has no audit store.
        let session_inferences = (state.session_events.is_some() && state.replay_policy.is_none())
            .then(|| std::mem::take(&mut selected.comparison.inferences));
        let deferred_headers =
            std::mem::take(&mut selected.comparison.deferred_http_request_headers);
        if let Err(error) = state
            .native
            .contracts
            .commit_comparison(selected.comparison, request_identity)
        {
            state.native.core.fail(index, &ticket);
            return Err(error.into());
        }
        if let Some(sequence) = deferred_sequence
            && let Err(error) = state
                .session_events
                .as_mut()
                .context("deferred HTTP headers require a managed Source session")
                .and_then(|session| {
                    session.record_http_header_findings(
                        sequence,
                        &deferred_headers,
                        observation
                            .observation_id
                            .filter(|_| observation.observation_retained),
                    )
                })
        {
            state.native.core.fail(index, &ticket);
            return Err(error.into());
        }
        if let Err(error) = state
            .native
            .observe_session_request(index, self.message.as_ref())
        {
            state.native.core.fail(index, &ticket);
            return Err(error.into());
        }
        if let Some(trace) = session_inferences
            && let Some(session) = &mut state.session_events
        {
            session.policy_inferences.merge(trace);
        }
        if let Some(position) = &self.fifo {
            if at_head {
                position.matched_head(index);
            } else {
                position.observed();
            }
        }
        if ranked {
            tracing::trace!(
                protocol = self.protocol.as_str(),
                source_seq = recorded_sequence,
                source_lane = state.native.core.exchanges[index].native.lane.as_deref(),
                early_at_seq,
                target_observation_id = observation.observation_id.map(tracing::field::display),
                new_mappings = selected.new_mappings,
                "admitted dependency request"
            );
        }
        Ok(Matched {
            index,
            ticket,
            observed: self.observed,
            delay,
            case: observation.case.clone(),
            epoch: state.admission_epoch,
            run_owned,
            storage,
            read_reply,
            fifo: self.fifo.take(),
        })
    }

    fn wait_dependency<'a>(
        &self,
        state: &'a RuntimeState<P>,
        _: &admission::RequestAdmission,
        error: &Rejected,
    ) -> Option<admission::request::WaitDependency<'a>> {
        let blocker = error.blocker?;
        let barrier = if state.session_events.is_some()
            || state.native.core.exchanges[blocker].source.source == ReplaySource::Case
        {
            admission::Barrier::Admitted
        } else {
            admission::Barrier::Delivered
        };
        Some(admission::request::WaitDependency::slot(
            &state.native.core.lifecycle,
            blocker,
            barrier,
        ))
    }

    fn interrupted(&self, reason: &'static str) -> Rejected {
        Rejected {
            reason: reason.into(),
            blocker: None,
            kind: RejectionKind::Other,
        }
    }

    fn on_rejected(
        &mut self,
        state: &mut RuntimeState<P>,
        observation: &admission::RequestAdmission,
        error: &Rejected,
    ) {
        if error.kind == RejectionKind::LocalControl
            || self.admission.allows_local_response() && error.kind == RejectionKind::NoMatch
        {
            return;
        }
        let timed_out = error.reason == traffic_replay::request::MISSING_REQUEST_TIMEOUT;
        let request_mismatch = error.kind == RejectionKind::NoMatch || timed_out;
        let session_mismatch = self
            .request_session
            .as_ref()
            .filter(|_| request_mismatch)
            .and_then(|request| {
                let step = state.native.core.session_step_mismatch(
                    self.protocol,
                    &self.endpoint,
                    self.message.as_ref(),
                    request,
                )?;
                Some(session_mismatch_reason(step, request))
            });
        let reason = session_mismatch.as_deref().unwrap_or(&error.reason);
        if let Some(session) = &mut state.session_events {
            let (witness, later_source_seq) = if timed_out && session_mismatch.is_none() {
                missing_request_witness(self, &state.native, session, observation)
            } else {
                (
                    observation
                        .observation_id
                        .filter(|_| observation.observation_retained),
                    None,
                )
            };
            let rejected = observation.observation_id.map(|id| {
                crate::replay::session::RejectedArrival::rejected(
                    id,
                    observation.observation_retained,
                    self,
                    session_mismatch.is_some(),
                )
            });
            session.fail_request(
                &state.native,
                rejected,
                None,
                witness,
                reason,
                later_source_seq,
            );
        }
        state.native.record_failure(
            self.protocol,
            &self.endpoint,
            observation.case.clone(),
            (observation.event_index, observation.observation_id),
            reason,
            self.diagnostics
                .take()
                .map(Arc::unwrap_or_clone)
                .unwrap_or_default(),
        );
    }
}

fn missing_request_witness(
    request: &Request,
    native: &Inventory,
    session: &crate::replay::session::Session,
    observation: &admission::RequestAdmission,
) -> (Option<Uuid>, Option<u64>) {
    let Some(head) = session
        .runtime
        .expected()
        .filter(|head| head.kind == traffic_replay::EventKind::Request)
    else {
        return (None, None);
    };
    if observation.observation_retained
        && let Some(id) = observation.observation_id
        && let Ok(Some(later_seq)) = native.core.later_exact_source_sequence(
            head,
            &match_context(request, native, observation.case.as_deref()),
        )
    {
        return (Some(id), Some(later_seq));
    }
    // Any waiter can expire first. Keep the timeout evidence on the missing resource.
    let waiting = native
        .core
        .session_exchange(head.dependency_sequence)
        .and_then(|source| {
            session
                .pending_requests
                .first_for(source.protocol, &source.native.endpoint)
        });
    (waiting, None)
}

fn session_mismatch_reason(step: &ReplaySessionStep, target: &RequestSession) -> String {
    let detail = match step {
        ReplaySessionStep::Start | ReplaySessionStep::InTransaction if target.autocommit => {
            "Source requires an open transaction; Target sent the matching statement in autocommit".into()
        }
        ReplaySessionStep::Continue { after, .. }
        | ReplaySessionStep::ReadOnlyEnd { after }
        | ReplaySessionStep::AutocommitCommit { after } => {
            format!("Source requires the preceding transaction exchange {after:?} on the same connection; Target predecessor was {:?}", target.after)
        }
        ReplaySessionStep::ImplicitStart => {
            "Source requires this statement to open an implicit transaction; Target connection has a different transaction state".into()
        }
        _ => format!(
            "Source requires session step {step:?}; Target transaction state was autocommit={}, can_start={}, has_predecessor={}",
            target.autocommit, target.can_start, target.after.is_some(),
        ),
    };
    format!("native request structure matched, but the transaction did not: {detail}")
}

fn schema_connection_matches(
    prior: Option<uuid::Uuid>,
    next: &traffic_model::recording::ProtocolRef,
) -> bool {
    prior.is_none_or(|id| next.connection_id() == Some(id))
}

#[test]
fn schema_cache_cannot_use_a_concurrent_connection_as_evidence() {
    use traffic_model::recording::ProtocolRef;
    let connection = uuid::Uuid::new_v4();
    let next = ProtocolRef::connection("mysql", connection, 12);
    assert!(!schema_connection_matches(
        Some(uuid::Uuid::new_v4()),
        &next
    ));
    assert!(schema_connection_matches(Some(connection), &next));
    assert!(schema_connection_matches(None, &next));
}
