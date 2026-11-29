//! Keep optimistic comparisons from consuming a different concurrent request.
use super::*;

pub(super) fn compare_request<R: RuleRuntime>(
    exchange: &PreparedExchange<R>,
    prepared: &R::Prepared,
    actual: &dyn ProtocolMessage,
    context: &MatchContext<'_, R>,
    clocks: &impl Fn(&PreparedExchange<R>) -> R::Context,
    session_trace: bool,
) -> Result<R::Comparison> {
    let comparison = R::compare(prepared, actual, clocks(exchange), context.metadata)?;
    if session_trace
        && !R::passed(&comparison)
        && let Some(source) = exchange.native.request()
        && actual.exact_request_reordering_of(source)
    {
        // The protocol proved that reordering the Target's unchanged values
        // reconstructs the Source view. Keep physical value-rule locations.
        return R::compare(prepared, source, clocks(exchange), context.metadata);
    }
    Ok(comparison)
}

impl<R: RuleRuntime> ExchangeInventory<R> {
    pub(super) fn has_closer_concurrent_request(
        &self,
        head: &PreparedExchange<R>,
        forms: &RequestForms<'_>,
        context: &MatchContext<'_, R>,
        current: &R::Comparison,
        clocks: &impl Fn(&PreparedExchange<R>) -> R::Context,
        validate: &impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<()>,
    ) -> Result<bool> {
        let inferred = R::inferred_identity_count(current);
        if inferred == 0
            || context.session.is_some()
            || context.lane.is_some()
            || head.session_step.is_some()
            || !head.source.source.is_run_owned()
        {
            return Ok(false);
        }
        for (index, crossed_output) in self.lifecycle.sequence.concurrent_request_tail() {
            let Some(exchange) = self.exchanges.get(index) else {
                continue;
            };
            let lane = exchange.native.lane.as_deref();
            if exchange.protocol != head.protocol
                || exchange.native.endpoint != head.native.endpoint
                || exchange.session_step.is_some()
                || lane.is_some() && lane == head.native.lane.as_deref()
                || !self
                    .lifecycle
                    .live_status(index, exchange.status)
                    .is_available()
                || !self.sessions.accepts(
                    exchange.protocol,
                    &exchange.native.endpoint,
                    lane,
                    context.session,
                )
                || self.lane_blocker(index).is_some()
            {
                continue;
            }
            let Some(prepared) = &exchange.request else {
                continue;
            };
            let Some(message) = forms.matching(prepared, exchange)? else {
                continue;
            };
            let compared = R::compare(prepared, message, clocks(exchange), context.metadata)?;
            let candidate_inferences = R::inferred_identity_count(&compared);
            // No claim or correspondence is committed here. Keep this Target
            // request parked until its better Source candidate reaches the head.
            if R::passed(&compared)
                && candidate_inferences < inferred
                && (!crossed_output
                    || (candidate_inferences == 0
                        && !R::has_deferred_findings(prepared, &compared)))
                && validate(exchange, &compared).is_ok()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
