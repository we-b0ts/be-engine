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
    // The exact Target request can already be parked even when its competitor's
    // own Source request is well outside the lookahead window.
    for peer in pending.candidates(
        request.protocol,
        &request.endpoint,
        observation.observation_id,
    ) {
        if peer.case != observation.case
            || peer.epoch != state.admission_epoch
            || peer
                .owner
                .as_ref()
                .and_then(|owner| owner.epoch)
                .is_some_and(|epoch| epoch != state.admission_epoch)
        {
            continue;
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
        if native.core.has_better_parked_request(
            current.index,
            current.new_mappings,
            context,
            |e| native.clocks(e.index, peer.observed, false),
            |e, c| {
                check_request_owner(peer.owner.as_ref(), e)?;
                request_mapping_cost(native, e.index, c)
            },
        )? {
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
    if let Some(later) = later {
        let until = pending.begin_arbitration(current.index, Some(later), &session.runtime);
        if tokio::time::Instant::now() < until {
            return Err(waiting(Some(until)));
        }
    }
    Ok(())
}
