//! Select exact Source reads for pending Target requests without claiming delivery.

use super::*;
use crate::SourceEvent;

impl<R: RuleRuntime> ExchangeInventory<R> {
    pub fn pending_read_slot(
        &self,
        head: SourceEvent,
        context: &MatchContext<'_, R>,
        clocks: impl Fn(&PreparedExchange<R>) -> R::Context,
        validate: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<()>,
    ) -> Result<Option<usize>> {
        if !self.lifecycle.sequence.is_streaming_session()
            || context.session.is_some()
            || context.lane.is_some()
            || context.request_session.is_some()
            || !(context.request.replay_read_keys().is_some()
                || context.request.replay_is_concurrent_read())
        {
            return Ok(None);
        }
        let first = usize::try_from(head.sequence)?;
        let through = first.saturating_add(crate::early_reply::MAX_EVENTS);
        let forms = RequestForms::new(
            context.request,
            None,
            context.request_projection,
            &self.tasks,
        )?;
        let candidates = self.request_candidates(context, ScopePartition::Run, &forms)?;
        for index in candidates
            .after(first.saturating_sub(1))
            .take_while(|&index| index <= through)
            .take(128)
        {
            let exchange = &self.exchanges[index];
            let (Some(lane), Some(capture), Some(prepared)) = (
                exchange.native.lane.as_deref(),
                exchange.source.capture.as_ref(),
                exchange.request.as_ref(),
            ) else {
                continue;
            };
            if !capture.semantic_required
                || exchange.session_step.is_some()
                || !self
                    .lifecycle
                    .live_status(index, exchange.status)
                    .is_available()
                || !self.sessions.accepts(
                    exchange.protocol,
                    &exchange.native.endpoint,
                    Some(lane),
                    None,
                )
            {
                continue;
            }
            let Some(form) = forms.matching(prepared, exchange)? else {
                continue;
            };
            let comparison = compare_request(exchange, prepared, form, context, &clocks, true)?;
            if !R::passed(&comparison) || validate(exchange, &comparison).is_err() {
                continue;
            }
            // Protect the first compatible read. A lane predecessor may be
            // admitted before this read reaches the Source frontier, so a
            // reservation for a later copy could block the exact head match.
            let exact = R::projection(prepared)
                .is_some_and(|source| source.exactly_matches(&form.projection))
                && R::inferred_identity_count(&comparison) == 0
                && !R::has_deferred_findings(prepared, &comparison);
            return Ok((exact && self.source_lane_ready(index)).then_some(index));
        }
        Ok(None)
    }
}
