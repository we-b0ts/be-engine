//! Keep optimistic comparisons from consuming a different concurrent request.
use super::*;

pub const REQUEST_MATCH_GRACE: std::time::Duration = std::time::Duration::from_millis(100);
const SOURCE_MATCH_WINDOW: std::time::Duration = std::time::Duration::from_millis(100);
pub(super) const MAX_LATER_REQUEST_CANDIDATES: usize = 32;

#[derive(Clone, Copy)]
pub(super) enum ExactRequestWindow {
    Nearby,
    EarlyRead,
    Concurrent { through: usize },
}

pub(super) fn compare_request<R: RuleRuntime>(
    exchange: &PreparedExchange<R>,
    prepared: &R::Prepared,
    actual: &RequestForm<'_>,
    context: &MatchContext<'_, R>,
    clocks: &impl Fn(&PreparedExchange<R>) -> R::Context,
    session_trace: bool,
) -> Result<R::Comparison> {
    let comparison = actual.compare::<R>(prepared, clocks(exchange), context.metadata)?;
    if session_trace
        && (!R::passed(&comparison) || R::inferred_identity_count(&comparison) > 0)
        && let Some(source) = exchange.native.request()
        && (actual.message.exact_request_reordering_of(source)
            || (matches!(
                exchange.session_step,
                Some(ReplaySessionStep::Start | ReplaySessionStep::Continue { end: false, .. })
            ) && context
                .request_session
                .and_then(|s| s.control.as_ref())
                .is_some_and(|c| c.accepts(source, actual.message))))
    {
        // The protocol proved that reordering the Target's unchanged values
        // reconstructs the Source view. Keep physical value-rule locations.
        return R::compare(prepared, source, clocks(exchange), context.metadata);
    }
    Ok(comparison)
}

impl<R: RuleRuntime> ExchangeInventory<R> {
    /// An overlapping Source request with an exact header contract takes
    /// precedence over deferring a header repair at the current frontier.
    pub(super) fn wait_for_matching_request_headers(
        &self,
        index: usize,
        forms: &RequestForms<'_>,
        context: &MatchContext<'_, R>,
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
        let Some(window) = self.lifecycle.sequence.overlapping_request_window(index) else {
            return Ok(false);
        };
        let candidates = self.request_candidates(context, ScopePartition::Run, forms)?;
        for next in candidates
            .after(index)
            .take_while(|next| *next <= window.end)
            .take(MAX_LATER_REQUEST_CANDIDATES)
        {
            let exchange = &self.exchanges[next];
            if !self.later_request_is_eligible(exchange) {
                continue;
            }
            let Some(prepared) = &exchange.request else {
                continue;
            };
            let Some(form) = forms.matching(prepared, exchange)? else {
                continue;
            };
            let compared = compare_request(exchange, prepared, form, context, clocks, true)?;
            if R::passed(&compared)
                && !R::has_deferred_findings(prepared, &compared)
                && matches!(cost(exchange, &compared), Ok(0))
            {
                tracing::debug!(
                    head = index,
                    candidate = next,
                    "prefer exact request headers"
                );
                return Ok(true);
            }
        }
        Ok(window.refilling)
    }

    /// Find a better match at an eligible Source connection's first unclaimed request.
    pub(super) fn preferred_later_request(
        &self,
        index: usize,
        current_cost: usize,
        forms: &RequestForms<'_>,
        context: &MatchContext<'_, R>,
        clocks: &impl Fn(&PreparedExchange<R>) -> R::Context,
        cost: &impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<usize>,
    ) -> Result<Option<usize>> {
        let head = &self.exchanges[index];
        if context.session.is_some()
            || context.lane.is_some()
            || head.session_step.is_some()
            || !head.source.source.is_run_owned()
        {
            return Ok(None);
        }
        let Some(window) = self
            .lifecycle
            .sequence
            .request_window_end(index, SOURCE_MATCH_WINDOW)
        else {
            return Ok(None);
        };
        // RPC callbacks can identify a request even with fresh per-call values.
        let rank_callbacks = current_cost > 1
            && context.request.replay_has_correlated_callback()
            && head
                .native
                .request()
                .is_some_and(|source| source.replay_has_correlated_callback());
        // A single-key write may carry a fresh value, such as a lease token.
        // Preserve the full unchanged key when it identifies a better Source
        // candidate, even if the token still needs its own correspondence.
        let distinct_write_key = if context.request.replay_writes_single_cache_key() {
            context.request.cache_key_slot()?.and_then(|slot| {
                let source = R::projection(head.request.as_ref()?)?;
                let original = source.values.get(&slot.location)?;
                let target = forms.primary.projection.values.get(&slot.location)?;
                (original.bytes != target.bytes).then_some((slot.location, target))
            })
        } else {
            None
        };
        let candidates = self.request_candidates(context, ScopePartition::Run, forms)?;
        for next in candidates
            .after(index)
            .take_while(|next| *next <= window.end)
            .take(MAX_LATER_REQUEST_CANDIDATES)
        {
            let exchange = &self.exchanges[next];
            if !self.later_request_is_eligible(exchange) {
                continue;
            }
            let Some(prepared) = &exchange.request else {
                continue;
            };
            let Some(form) = forms.matching(prepared, exchange)? else {
                continue;
            };
            let compared = compare_request(exchange, prepared, form, context, clocks, true)?;
            if !R::passed(&compared) {
                continue;
            }
            let Ok(candidate_cost) = cost(exchange, &compared) else {
                continue;
            };
            if candidate_cost == 0 {
                return Ok(Some(next));
            }
            if candidate_cost >= current_cost || R::has_deferred_findings(prepared, &compared) {
                continue;
            }
            let callback = rank_callbacks
                && exchange
                    .native
                    .request()
                    .is_some_and(|source| source.replay_has_correlated_callback());
            let write_key = distinct_write_key
                .as_ref()
                .is_some_and(|(location, target)| {
                    R::projection(prepared)
                        .and_then(|source| source.values.get(location))
                        .is_some_and(|source| {
                            source.bytes == target.bytes
                                && source.scalar_encoding == target.scalar_encoding
                        })
                });
            if callback || write_key {
                return Ok(Some(next));
            }
        }
        Ok(None)
    }

    fn later_request_is_eligible(&self, exchange: &PreparedExchange<R>) -> bool {
        exchange.session_step.is_none()
            && exchange
                .source
                .capture
                .as_ref()
                .is_some_and(|capture| capture.semantic_required)
            && self
                .lifecycle
                .live_status(exchange.index, exchange.status)
                .is_available()
            && self.source_lane_ready(exchange.index)
            && self.sessions.accepts(
                exchange.protocol,
                &exchange.native.endpoint,
                exchange.native.lane.as_deref(),
                None,
            )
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
                || !self.source_lane_ready(index)
            {
                continue;
            }
            let Some(prepared) = &exchange.request else {
                continue;
            };
            let Some(form) = forms.matching(prepared, exchange)? else {
                continue;
            };
            let compared = form.compare::<R>(prepared, clocks(exchange), context.metadata)?;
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
                |exchange, prepared, form| {
                    let compared =
                        form.compare::<R>(prepared, clocks(exchange), context.metadata)?;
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
        let forms = RequestForms::new(
            context.request,
            context.request_session,
            context.request_projection,
            &self.tasks,
        )?;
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
            &RequestForm<'_>,
        ) -> Result<Option<T>>,
    ) -> Result<Option<(u64, T)>> {
        let (through, max_candidates, max_source_gap_micros) = match window {
            ExactRequestWindow::Nearby => (usize::MAX, MAX_LATER_REQUEST_CANDIDATES, 100_000),
            ExactRequestWindow::EarlyRead => {
                (usize::MAX, 128, crate::early_reply::MAX_SOURCE_GAP_MICROS)
            }
            ExactRequestWindow::Concurrent { through } => (
                through,
                MAX_LATER_REQUEST_CANDIDATES,
                crate::early_reply::MAX_SOURCE_GAP_MICROS,
            ),
        };
        let Some(head_capture) = &head.source.capture else {
            return Ok(None);
        };
        if head.native.lane.is_none() || !self.lifecycle.sequence.is_streaming_session() {
            return Ok(None);
        }
        let candidates = self.request_candidates(context, ScopePartition::Run, forms)?;
        if matches!(window, ExactRequestWindow::Concurrent { .. })
            && candidates
                .clone()
                .after(head.index)
                .nth(max_candidates)
                .is_some_and(|index| index <= through)
        {
            // A sibling with a different reply could be beyond the proof budget.
            return Ok(None);
        }
        for index in candidates
            .after(head.index)
            .take_while(|&index| index <= through)
            .take(max_candidates)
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
                || !self.source_lane_ready(index)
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
                && let Some(accepted) = accepts(exchange, prepared, form)?
            {
                return Ok(Some((capture.sequence, accepted)));
            }
        }
        Ok(None)
    }
}
