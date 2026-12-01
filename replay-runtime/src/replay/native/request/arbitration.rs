//! Arbitrate independent Target requests before publishing any new ID bindings.
use super::*;
use traffic_contract::compare::Comparison;
use traffic_replay::exchange::SelectedExchange;

pub(super) fn independent(request: &Request) -> bool {
    request.admission == RequestAdmission::Required
        && request.session.is_none()
        && request.lane.is_none()
        && request.session_owner.is_none()
        && request.request_session.as_ref().is_none_or(|s| {
            s.after.is_none() && !s.implicit_start_pending && !s.autocommit_completion
        })
}

pub(super) fn candidate(
    request: &Request,
    observation: &admission::RequestAdmission,
    epoch: u64,
) -> Option<PendingCandidate> {
    independent(request).then(|| PendingCandidate {
        message: Arc::clone(&request.message),
        observed: request.observed,
        case: observation.case.clone(),
        epoch,
    })
}

pub(super) fn admit<P: ReplayProtocolSet>(
    state: &RuntimeState<P>,
    request: &Request,
    observation: &admission::RequestAdmission,
    current: &SelectedExchange<Comparison>,
    prefer_nearby: bool,
) -> Result<(), Rejected> {
    let Some(session) = &state.session_events else {
        return Ok(());
    };
    if current.new_mappings == 0
        || state.native.core.exchanges[current.index]
            .session_step
            .is_some()
    {
        return Ok(());
    }
    let Some(until) =
        session
            .pending_requests
            .deadline(current.index, &session.runtime, prefer_nearby)
    else {
        return Ok(());
    };
    let native = &state.native;
    let waiting = |at| Rejected {
        kind: RejectionKind::PreferRequest(at),
        blocker: None,
        reason: "waiting for a closer Target request".into(),
    };
    if prefer_nearby && tokio::time::Instant::now() < until {
        return Err(waiting(Some(until)));
    }
    // A live peer may already be ready even if this task won the mutex at
    // expiry. Preview the same admissibility checks, without claiming its slot.
    for peer in session.pending_requests.candidates(
        request.protocol,
        &request.endpoint,
        observation.observation_id,
    ) {
        if peer.case != observation.case || peer.epoch != state.admission_epoch {
            continue;
        }
        let context = MatchContext {
            protocol: request.protocol,
            endpoint: &request.endpoint,
            active_case: peer.case.as_deref(),
            request: peer.message.as_ref(),
            session: None,
            lane: None,
            request_session: None,
            metadata: native.contracts.metadata(),
        };
        let selected = native.core.select_ranked_request(
            context,
            |e| native.clocks(e.index, peer.observed, false),
            |e, c| request_mapping_cost(native, e.index, c),
            |_, _| Ok(()),
        )?;
        let selected = match selected {
            Selection::Matched(peer) | Selection::PreferNearby(peer) => peer,
            _ => continue,
        };
        if selected.index == current.index && selected.new_mappings < current.new_mappings {
            return Err(waiting(None));
        }
    }
    Ok(())
}
