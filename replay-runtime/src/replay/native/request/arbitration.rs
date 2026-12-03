//! Prefer an eligible Target request before publishing a new ID binding.
use super::*;
use traffic_contract::compare::Comparison;
use traffic_replay::exchange::SelectedExchange;

pub(super) fn candidate(
    request: &Request,
    observation: &admission::RequestAdmission,
    epoch: u64,
) -> Option<PendingCandidate> {
    (request.admission == RequestAdmission::Required).then(|| PendingCandidate {
        message: Arc::clone(&request.message),
        observed: request.observed,
        case: observation.case.clone(),
        epoch,
        session: request.session,
        lane: request.lane.clone(),
        request_session: request.request_session.clone(),
        owner: request.session_owner.clone(),
    })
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
    // A real Target peer can already be waiting even if its competitor's
    // Source request is outside the lookahead window.
    for peer in pending.candidates(
        request.protocol,
        &request.endpoint,
        observation.observation_id,
    ) {
        if better(&peer)? {
            // Wake the winner, and retry on cancellation even if no timer was armed.
            pending.begin_arbitration(current.index, later, &session.runtime);
            tracing::debug!(
                head = current.index,
                current_cost = current.new_mappings,
                "prefer already parked Target request"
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
    if let Some(later) = later {
        let until = pending.begin_arbitration(current.index, Some(later), &session.runtime);
        if tokio::time::Instant::now() < until {
            return Err(waiting(Some(until)));
        }
    }
    Ok(())
}
