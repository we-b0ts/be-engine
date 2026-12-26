//! Admit native exchanges against the Target connection and delivered predecessor.
use super::*;

impl<R: RuleRuntime> ExchangeInventory<R> {
    /// Inspect the unique eligible Source request at the live sequence heads.
    /// Rejected commands never claim or advance an exchange.
    pub fn expected_request(
        &self,
        protocol: ProtocolId,
        endpoint: &Endpoint,
        active_case: Option<&str>,
        session: &RequestSession,
    ) -> Option<&PreparedExchange<R>> {
        let expected = [
            self.lifecycle.sequence.expected_in(ReplaySource::Case),
            self.lifecycle.sequence.expected_in(ReplaySource::Startup),
        ];
        let mut eligible = expected
            .iter()
            .flatten()
            .flat_map(|indices| indices.iter())
            .map(|&index| &self.exchanges[index])
            .filter(|exchange| {
                let source = &exchange.source;
                (source.source.is_run_owned()
                    || source.source == ReplaySource::Case
                        && source.case_id.as_deref() == active_case)
                    && exchange.protocol == protocol
                    && &exchange.native.endpoint == endpoint
                    && self
                        .lifecycle
                        .live_status(exchange.index, exchange.status)
                        .is_available()
                    && self.sessions.accepts(
                        protocol,
                        endpoint,
                        exchange.native.lane.as_deref(),
                        None,
                    )
                    && accepts_session(exchange.session_step.as_ref(), Some(session))
                    && self.lane_blocker(exchange.index).is_none()
            });
        let exchange = eligible.next()?;
        eligible.next().is_none().then_some(exchange)
    }

    /// Resolve a recorded admission on either a streamed or frozen Session.
    pub fn session_exchange(&self, dependency: u64) -> Option<&PreparedExchange<R>> {
        let index = self.lifecycle.sequence.session_position(dependency)?;
        self.exchanges.get(index)
    }

    /// Cached observations must not bypass protected worker bindings.
    pub fn same_observation_owner(
        &self,
        target: &dyn ProtocolMessage,
        source: &dyn ProtocolMessage,
    ) -> bool {
        self.matches_observation_owner(target, source.request_observation())
    }

    pub fn matches_observation_owner(
        &self,
        target: &dyn ProtocolMessage,
        source: Option<&traffic_model::observation::RequestObservation>,
    ) -> bool {
        let Some(target) = target.request_observation() else {
            return false;
        };
        let Some(source) = source else {
            return false;
        };
        target.scope == source.scope
            && self.tasks.target_task(Some(target)) == self.tasks.source_task(Some(source))
    }

    pub fn independent_request_at_head(
        &self,
        protocol: ProtocolId,
        endpoint: &Endpoint,
        control: &dyn ProtocolMessage,
    ) -> bool {
        self.expected_request(protocol, endpoint, None, &RequestSession::default())
            .is_some_and(|exchange| {
                exchange.session_step.is_none()
                    && exchange
                        .native
                        .request()
                        .is_some_and(|request| control.same_session_identity(request))
            })
    }

    /// Explain a request that reached the Source statement shape but did not
    /// qualify for its transaction step. This runs only on a terminal failure.
    pub fn session_step_mismatch(
        &self,
        protocol: ProtocolId,
        endpoint: &Endpoint,
        message: &dyn ProtocolMessage,
        session: &RequestSession,
    ) -> Option<&ReplaySessionStep> {
        let expected = self.lifecycle.sequence.expected_in(ReplaySource::Startup)?;
        let [index] = expected.as_slice() else {
            return None;
        };
        let exchange = self.exchanges.get(*index)?;
        let step = exchange.session_step.as_ref()?;
        if exchange.protocol != protocol
            || &exchange.native.endpoint != endpoint
            || matches!(
                step,
                ReplaySessionStep::Optional | ReplaySessionStep::Unverified
            )
            || accepts_session(Some(step), Some(session))
        {
            return None;
        }
        let prepared = exchange.request.as_ref()?;
        let forms = RequestForms::new(message, Some(session), None, &self.tasks).ok()?;
        forms.matching(prepared, exchange).ok().flatten()?;
        Some(step)
    }
}

pub(super) fn accepts_session(
    step: Option<&ReplaySessionStep>,
    session: Option<&RequestSession>,
) -> bool {
    let after = session.and_then(|session| session.after.as_ref());
    if session.is_some_and(|session| session.autocommit_completion) {
        return matches!(step, Some(ReplaySessionStep::AutocommitCommit { after: expected })
            if after == Some(expected));
    }
    if session.is_some_and(|session| session.implicit_start_pending) {
        return step == Some(&ReplaySessionStep::ImplicitStart)
            && after.is_none()
            && session.is_some_and(|session| session.can_start);
    }
    match step {
        None => after.is_none(),
        Some(ReplaySessionStep::Optional | ReplaySessionStep::Unverified) => false,
        Some(ReplaySessionStep::AutocommitWrite) => {
            after.is_none()
                && session.is_some_and(|session| session.can_start || session.autocommit)
        }
        Some(
            ReplaySessionStep::Start
            | ReplaySessionStep::ImplicitStart
            | ReplaySessionStep::InTransaction,
        ) => after.is_none() && session.is_some_and(|session| session.can_start),
        Some(
            ReplaySessionStep::Continue {
                after: expected, ..
            }
            | ReplaySessionStep::ReadOnlyEnd { after: expected }
            | ReplaySessionStep::AutocommitCommit { after: expected },
        ) => after == Some(expected),
    }
}
