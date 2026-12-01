//! Keep optimistic comparisons from consuming a different concurrent request.
use super::*;

pub const REQUEST_MATCH_GRACE: std::time::Duration = std::time::Duration::from_millis(5);
const MATCH_CANDIDATES: usize = 8;

#[derive(Clone, Copy)]
pub(super) enum ExactRequestWindow {
    Nearby,
    EarlyRead,
}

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
    /// Preview only. Fast Replay can compress arbitrarily distant Source times.
    /// Seek by shape and inspect a bounded number of later postings.
    pub(super) fn has_better_nearby_request(
        &self,
        index: usize,
        forms: &RequestForms<'_>,
        context: &MatchContext<'_, R>,
        current_cost: usize,
        clocks: &impl Fn(&PreparedExchange<R>) -> R::Context,
        cost: &impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<usize>,
    ) -> Result<bool> {
        let head = &self.exchanges[index];
        if context.session.is_some()
            || context.lane.is_some()
            || head.session_step.is_some()
            || !head.source.source.is_run_owned()
        {
            return Ok(false);
        }
        let Some((runtime, published_end)) = self.lifecycle.sequence.request_window(index) else {
            return Ok(false);
        };
        let candidates = self.request_candidates(context, ScopePartition::Run, forms)?;
        let mut inspected = 0;
        for next in candidates
            .after(index)
            .take_while(|next| *next <= published_end)
            .take(MATCH_CANDIDATES)
        {
            inspected += 1;
            let exchange = &self.exchanges[next];
            if exchange.session_step.is_some()
                || exchange
                    .source
                    .capture
                    .as_ref()
                    .is_none_or(|capture| !capture.semantic_required)
                || !self
                    .lifecycle
                    .live_status(next, exchange.status)
                    .is_available()
                || !self.sessions.accepts(
                    exchange.protocol,
                    &exchange.native.endpoint,
                    exchange.native.lane.as_deref(),
                    None,
                )
            {
                continue;
            }
            let Some(prepared) = &exchange.request else {
                continue;
            };
            let Some(form) = forms.matching(prepared, exchange)? else {
                continue;
            };
            let compared =
                compare_request(exchange, prepared, form.message, context, clocks, true)?;
            if R::passed(&compared)
                && cost(exchange, &compared).is_ok_and(|other| other < current_cost)
            {
                tracing::debug!(
                    head = index,
                    candidate = next,
                    inspected,
                    "closer Source request"
                );
                return Ok(true);
            }
        }
        let refilling = inspected < MATCH_CANDIDATES && runtime.refill_request_window(index as u64);
        tracing::trace!(
            head = index,
            inspected,
            refilling,
            "no closer published Source request"
        );
        Ok(refilling)
    }

    pub(super) fn has_closer_concurrent_request(
        &self,
        head: &PreparedExchange<R>,
        forms: &RequestForms<'_>,
        context: &MatchContext<'_, R>,
        current_cost: usize,
        clocks: &impl Fn(&PreparedExchange<R>) -> R::Context,
        cost: &impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<usize>,
    ) -> Result<bool> {
        if context.session.is_some()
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
            let Some(form) = forms.matching(prepared, exchange)? else {
                continue;
            };
            let compared = R::compare(prepared, form.message, clocks(exchange), context.metadata)?;
            // No claim or correspondence is committed here. Keep this Target
            // request parked until its better Source candidate reaches the head.
            if R::passed(&compared)
                && let Ok(candidate_cost) = cost(exchange, &compared)
                && candidate_cost < current_cost
                && (!crossed_output
                    || (candidate_cost == 0 && !R::has_deferred_findings(prepared, &compared)))
            {
                return Ok(true);
            }
        }
        self.has_exact_nearby_request(head, forms, context, clocks, cost)
    }

    pub(super) fn has_exact_nearby_request(
        &self,
        head: &PreparedExchange<R>,
        forms: &RequestForms<'_>,
        context: &MatchContext<'_, R>,
        clocks: &impl Fn(&PreparedExchange<R>) -> R::Context,
        cost: &impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<usize>,
    ) -> Result<bool> {
        Ok(self
            .find_exact_request(
                head,
                forms,
                context,
                ExactRequestWindow::Nearby,
                |exchange, prepared, message| {
                    let compared =
                        R::compare(prepared, message, clocks(exchange), context.metadata)?;
                    Ok((R::passed(&compared) && cost(exchange, &compared).is_ok()).then_some(()))
                },
            )?
            .is_some())
    }

    /// Explain a request timeout using an exact match already in the live
    /// Source window. This does not reserve, consume, or compare a rule.
    pub fn later_exact_source_sequence(
        &self,
        head: crate::SourceEvent,
        context: &MatchContext<'_, R>,
    ) -> Result<Option<u64>> {
        if head.kind != crate::EventKind::Request
            || context.session.is_some()
            || context.lane.is_some()
            || !self.lifecycle.sequence.is_streaming_session()
        {
            return Ok(None);
        }
        let Some(head) = usize::try_from(head.dependency_sequence)
            .ok()
            .and_then(|index| self.exchanges.get(index))
        else {
            return Ok(None);
        };
        if head.protocol != context.protocol || head.native.endpoint != *context.endpoint {
            return Ok(None);
        }
        let forms = RequestForms::new(context.request, context.request_session)?;
        if let Some(prepared) = &head.request
            && let Some(form) = forms.matching(prepared, head)?
            && R::projection(prepared)
                .is_some_and(|source| source.exactly_matches(&form.projection))
        {
            return Ok(None);
        }
        Ok(self
            .find_exact_request(
                head,
                &forms,
                context,
                ExactRequestWindow::EarlyRead,
                |_, _, _| Ok(Some(())),
            )?
            .map(|(sequence, ())| sequence))
    }

    /// The strict schedule can interleave other connections' outputs and driver
    /// events between requests that race on Target. Search the prepared shape
    /// index in that case, while keeping admission at the original frontier.
    pub(super) fn find_exact_request<T>(
        &self,
        head: &PreparedExchange<R>,
        forms: &RequestForms<'_>,
        context: &MatchContext<'_, R>,
        window: ExactRequestWindow,
        mut accepts: impl FnMut(
            &PreparedExchange<R>,
            &R::Prepared,
            &dyn ProtocolMessage,
        ) -> Result<Option<T>>,
    ) -> Result<Option<(u64, T)>> {
        let (max_candidates, max_source_gap_micros) = match window {
            ExactRequestWindow::Nearby => (32, 100_000),
            ExactRequestWindow::EarlyRead => (128, crate::early_reply::MAX_SOURCE_GAP_MICROS),
        };
        let (Some(head_lane), Some(head_capture)) =
            (head.native.lane.as_deref(), head.source.capture.as_ref())
        else {
            return Ok(None);
        };
        if !self.lifecycle.sequence.is_streaming_session() {
            return Ok(None);
        }
        let candidates = self.request_candidates(context, ScopePartition::Run, forms)?;
        let can_share_source_lane = matches!(window, ExactRequestWindow::EarlyRead)
            || context.request.replay_read_keys().is_some();
        for index in candidates.after(head.index).take(max_candidates) {
            let exchange = &self.exchanges[index];
            let (Some(lane), Some(capture), Some(prepared)) = (
                exchange.native.lane.as_deref(),
                exchange.source.capture.as_ref(),
                exchange.request.as_ref(),
            ) else {
                continue;
            };
            if (!can_share_source_lane && lane == head_lane)
                || !capture.semantic_required
                || capture
                    .started_at
                    .signed_duration_since(head_capture.started_at)
                    .num_microseconds()
                    .is_none_or(|gap| gap.unsigned_abs() > max_source_gap_micros)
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
            let (Some(source), Some(form)) =
                (R::projection(prepared), forms.matching(prepared, exchange)?)
            else {
                continue;
            };
            if source.exactly_matches(&form.projection)
                && let Some(accepted) = accepts(exchange, prepared, form.message)?
            {
                return Ok(Some((capture.sequence, accepted)));
            }
        }
        Ok(None)
    }
}
