//! Protect exact pending reads and prefer eligible Target requests for new ID bindings.
use super::*;
use crate::replay::session::pending_requests::PendingObservation;
use traffic_contract::compare::Comparison;
use traffic_replay::exchange::SelectedExchange;

pub(super) fn candidate(
    request: &Request,
    case: Option<&str>,
    epoch: u64,
) -> Option<PendingCandidate> {
    (request.admission == RequestAdmission::Required).then(|| PendingCandidate {
        message: Arc::clone(&request.message),
        projection: request.projection.clone(),
        observed: request.observed,
        case: case.map(str::to_owned),
        epoch,
        session: request.session,
        lane: request.lane.clone(),
        request_session: request.request_session.clone(),
        owner: request.session_owner.clone(),
    })
}

pub(super) fn reserve_pending_read<P: ReplayProtocolSet>(
    state: &RuntimeState<P>,
    request: &Request,
    observation: &admission::RequestAdmission,
    pending: &mut PendingObservation,
) {
    if request.admission != RequestAdmission::Required
        || request
            .fifo
            .as_ref()
            .is_some_and(|position| !position.is_front())
    {
        return;
    }
    let Some(session) = &state.session_events else {
        return;
    };
    let Some(head) = session.runtime.expected() else {
        return;
    };
    let native = &state.native;
    let context = match_context(request, native, observation.case.as_deref());
    let slot = native.core.pending_read_slot(
        head,
        &context,
        |exchange| native.clocks(exchange.index, request.observed, false),
        |exchange, comparison| {
            check_request_owner(request.session_owner.as_ref(), exchange)?;
            preview_request_identity(native, exchange.index, comparison).map(|_| ())
        },
    );
    if let Ok(Some(slot)) = slot
        && pending.reserve_read_slot(slot, state.admission_epoch, &session.runtime)
    {
        tracing::trace!(
            source_seq = native.recorded_sequence(slot),
            target_observation_id = observation.observation_id.map(tracing::field::display),
            "reserved recorded read for a pending dependency request"
        );
    }
}

pub(super) fn check_pending_read_slot<P: ReplayProtocolSet>(
    state: &RuntimeState<P>,
    observation: &admission::RequestAdmission,
    slot: usize,
) -> Result<(), Rejected> {
    let own_slot = observation
        .pending
        .as_ref()
        .and_then(PendingObservation::reserved_read_slot);
    let peer_reserved = state.session_events.as_ref().is_some_and(|session| {
        session.pending_requests.read_slot_reserved_for_peer(
            slot,
            observation.observation_id,
            state.admission_epoch,
        )
    });
    if own_slot.is_some_and(|reserved| reserved != slot) || peer_reserved {
        return Err(Rejected {
            kind: RejectionKind::PreferRequest(None),
            blocker: None,
            reason: "waiting for the reserved Source read".into(),
        });
    }
    Ok(())
}

pub(super) fn admit<P: ReplayProtocolSet>(
    state: &RuntimeState<P>,
    request: &Request,
    observation: &admission::RequestAdmission,
    current: &SelectedExchange<Comparison>,
    later: Option<usize>,
) -> Result<(), Rejected> {
    let Some(session) = &state.session_events else {
        return Ok(());
    };
    let native = &state.native;
    let waiting = |at| Rejected {
        kind: RejectionKind::PreferRequest(at),
        blocker: None,
        reason: "waiting for a closer Target request".into(),
    };
    let pending = &session.pending_requests;
    let better = |peer: &PendingCandidate| -> anyhow::Result<bool> {
        if peer.case != observation.case
            || peer.epoch != state.admission_epoch
            || peer
                .owner
                .as_ref()
                .and_then(|owner| owner.epoch)
                .is_some_and(|epoch| epoch != state.admission_epoch)
        {
            return Ok(false);
        }
        let context = MatchContext {
            protocol: request.protocol,
            endpoint: &request.endpoint,
            active_case: peer.case.as_deref(),
            request: peer.message.as_ref(),
            request_projection: peer.projection.as_deref(),
            session: peer.session,
            lane: peer.lane.as_deref(),
            request_session: peer.request_session.as_ref(),
            metadata: native.contracts.metadata(),
        };
        native.core.has_better_parked_request(
            current.index,
            current.new_mappings,
            context,
            |e| native.clocks(e.index, peer.observed, false),
            |e, c| {
                check_request_owner(peer.owner.as_ref(), e)?;
                request_mapping_cost(native, e.index, c)
            },
        )
    };
    // Check both parked requests and peers awaiting the matching lock. An
    // eligible peer published during grace still gets its turn after expiry.
    for peer in pending.candidates(
        request.protocol,
        &request.endpoint,
        observation.observation_id,
        current.index,
    ) {
        if better(&peer)? {
            // Wake the winner, and retry on cancellation even if no timer was armed.
            pending.begin_arbitration(current.index, later, &session.runtime);
            tracing::debug!(
                head = current.index,
                current_cost = current.new_mappings,
                "prefer already arrived Target request"
            );
            return Err(waiting(None));
        }
    }
    if let Some(position) = &request.fifo {
        // A pipeline can be fully decoded before even the first admission
        // future is polled. Compare its actual peers with this same head.
        for input in position.unobserved_peers() {
            let message = match native.event_session_request_projection() {
                Some(policy) => {
                    let Ok(message) = policy.native_request_projection(
                        request.protocol,
                        &request.endpoint,
                        input.message,
                        None,
                    ) else {
                        // A malformed peer is rejected by its own admission poll.
                        continue;
                    };
                    message
                }
                None => input.message,
            };
            let peer = PendingCandidate {
                message,
                projection: None,
                observed: input.observed.into(),
                epoch: state.admission_epoch,
                case: observation.case.clone(),
                session: None,
                lane: None,
                request_session: None,
                owner: None,
            };
            if better(&peer).unwrap_or(false) && position.wait_for_observation(input.ordinal) {
                return Err(waiting(None));
            }
        }
    }
    if later.is_some()
        || (current.new_mappings > 0 && request.message.replay_wait_for_exact_before_mapping())
    {
        let until = pending.begin_arbitration(current.index, later, &session.runtime);
        if tokio::time::Instant::now() < until {
            return Err(waiting(Some(until)));
        }
    }
    Ok(())
}
