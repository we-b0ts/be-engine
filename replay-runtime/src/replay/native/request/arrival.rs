//! Publish decoded Target requests before the matching lock and persist their evidence independently.
use super::*;
use crate::policy_evidence::ObservationRetention;
use crate::replay::{
    session::pending_requests::{ArrivingRequest, ObservationScope, PendingRequests},
    target_observation::TargetObservations,
};
use tokio::time::Instant;

pub(in crate::replay) struct Arrivals {
    pending: PendingRequests,
    observations: TargetObservations,
}

impl Arrivals {
    pub(in crate::replay) fn streaming<P: ReplayProtocolSet>(
        state: &RuntimeState<P>,
    ) -> Option<Self> {
        let session = state.session_events.as_ref()?;
        session.runtime.is_streaming().then(|| Self {
            pending: session.pending_requests.clone(),
            observations: state.target_observations.clone(),
        })
    }

    fn prepare(&self, request: &mut Request) -> Observation {
        let id = Uuid::new_v4();
        let (scope, arriving) = self
            .pending
            .arrive(id, request.protocol, &request.endpoint, |s| {
                arbitration::candidate(request, s.case.as_deref(), s.epoch)
            });
        let retention = persist(request, &self.observations, id, scope.case.as_deref());
        Observation {
            id,
            scope,
            retention,
            _arriving: arriving,
        }
    }
}

pub(super) struct Observation {
    id: Uuid,
    scope: ObservationScope,
    retention: Result<ObservationRetention>,
    _arriving: Option<ArrivingRequest>,
}

fn encode(request: &mut Request) -> Result<Vec<u8>> {
    if let Some(encoded) = request.evidence.take() {
        return encoded;
    }
    if let Some(projected) = &request.projection {
        return request.message.encode_request_evidence(projected);
    }
    let projected = request.message.project()?;
    request.message.encode_request_evidence(&projected)
}

fn persist(
    request: &mut Request,
    observations: &TargetObservations,
    id: Uuid,
    case: Option<&str>,
) -> Result<ObservationRetention> {
    let bytes = encode(request)?;
    observations.record(
        id,
        case,
        None,
        request.protocol.as_str(),
        request.observed,
        &bytes,
    )
}

pub(in crate::replay) async fn execute<P: ReplayProtocolSet>(
    state: &Arc<Mutex<RuntimeState<P>>>,
    request: &mut Request,
    arrivals: Option<&Arrivals>,
    deadline: Instant,
) -> Result<Matched, Rejected> {
    if request.admission != RequestAdmission::AutocommitCompletion {
        if let Some(arrivals) = arrivals {
            let prepared = arrivals.prepare(request);
            return traffic_replay::request::execute_with_observation(
                state,
                request,
                deadline,
                |request, state| observe(request, state, Some(prepared)),
            )
            .await;
        }
        request.evidence = Some(encode(request));
    }
    admission::request::execute(state, request, deadline).await
}

pub(super) fn observe<P: ReplayProtocolSet>(
    request: &mut Request,
    state: &mut RuntimeState<P>,
    prepared: Option<Observation>,
) -> admission::RequestAdmission {
    if request.admission == RequestAdmission::AutocommitCompletion {
        // Coverage uses the real UPDATE delivery instead of a second Target request.
        return admission::RequestAdmission::capture(state, None, None, None, false);
    }
    let observation = prepared.unwrap_or_else(|| {
        let id = Uuid::new_v4();
        let case = state.active_case_id.as_deref();
        let retention = persist(request, &state.target_observations, id, case);
        Observation {
            id,
            scope: ObservationScope {
                case: state.active_case_id.clone(),
                epoch: state.admission_epoch,
            },
            retention,
            _arriving: None,
        }
    });
    let event = state
        .native
        .order
        .reserve(observation.scope.case.as_deref());
    tracing::trace!(
        protocol = request.protocol.as_str(),
        target_observation_id = %observation.id,
        "observed dependency request"
    );
    admission::RequestAdmission {
        case: observation.scope.case,
        event_index: Some(event),
        observed_at: Some(request.observed),
        observation_id: Some(observation.id),
        observation_retained: state.target_observations.retained(&observation.retention),
        pending: None,
        epoch: observation.scope.epoch,
    }
}
