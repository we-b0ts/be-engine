//! Validate candidate values before claiming the active Source slot.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RequestPreference {
    Normal,
    Ranked,
    Competing { head: usize, cost: usize },
}

impl<R: RuleRuntime> ExchangeInventory<R> {
    pub fn select(
        &self,
        context: MatchContext<'_, R>,
        clocks: impl Fn(&PreparedExchange<R>) -> R::Context,
        validate: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<()>,
    ) -> Result<Selection<R::Comparison>> {
        self.select_observed(context, clocks, validate, |_, _| Ok(()))
    }

    pub fn select_observed(
        &self,
        context: MatchContext<'_, R>,
        clocks: impl Fn(&PreparedExchange<R>) -> R::Context,
        validate: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<()>,
        observe: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<()>,
    ) -> Result<Selection<R::Comparison>> {
        self.select_with_cost(
            context,
            clocks,
            |e, c| {
                validate(e, c)?;
                Ok(R::inferred_identity_count(c))
            },
            observe,
            RequestPreference::Normal,
        )
    }

    pub fn select_ranked_request(
        &self,
        context: MatchContext<'_, R>,
        clocks: impl Fn(&PreparedExchange<R>) -> R::Context,
        cost: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<usize>,
        observe: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<()>,
    ) -> Result<Selection<R::Comparison>> {
        self.select_with_cost(context, clocks, cost, observe, RequestPreference::Ranked)
    }

    /// Use normal eligibility checks. Only a closer match for this slot needs
    /// further ordering checks; unrelated parked requests cannot delay it.
    pub fn has_better_parked_request(
        &self,
        head: usize,
        cost_limit: usize,
        context: MatchContext<'_, R>,
        clocks: impl Fn(&PreparedExchange<R>) -> R::Context,
        cost: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<usize>,
    ) -> Result<bool> {
        let selection = self.select_with_cost(
            context,
            clocks,
            cost,
            |_, _| Ok(()),
            RequestPreference::Competing {
                head,
                cost: cost_limit,
            },
        )?;
        Ok(matches!(
            selection,
            Selection::Matched(_) | Selection::PreferLater { .. }
        ))
    }

    fn candidates_for_scope(
        &self,
        context: &MatchContext<'_, R>,
        source: ReplaySource,
        forms: &RequestForms<'_>,
    ) -> Result<impl Iterator<Item = usize>> {
        let heads = self.lifecycle.sequence.expected_in(source);
        // Registration requires a concrete Case owner. In a run-only Session
        // there cannot be a candidate for an absent Case.
        let by_shape =
            if heads.is_none() && (source != ReplaySource::Case || context.active_case.is_some()) {
                Some(self.request_candidates(
                    context,
                    ScopePartition::new(source, context.active_case),
                    forms,
                )?)
            } else {
                None
            };
        Ok(heads
            .into_iter()
            .flatten()
            .chain(by_shape.into_iter().flatten()))
    }

    fn select_with_cost(
        &self,
        context: MatchContext<'_, R>,
        clocks: impl Fn(&PreparedExchange<R>) -> R::Context,
        cost: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<usize>,
        observe: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<()>,
        preference: RequestPreference,
    ) -> Result<Selection<R::Comparison>> {
        let session_trace = self.lifecycle.sequence.is_session_trace();
        let track_exact = preference == RequestPreference::Ranked
            && self.lifecycle.sequence.allows_stalled_replies();
        let forms = RequestForms::new(
            context.request,
            context.request_session,
            context.request_projection,
            &self.tasks,
        )?;
        let case = self.candidates_for_scope(&context, ReplaySource::Case, &forms)?;
        let run = self.candidates_for_scope(&context, ReplaySource::Startup, &forms)?;
        let mut inspected = 0;
        let mut unverified = false;
        let selected = command::choose(
            &self.exchanges,
            context.active_case,
            case,
            run,
            |index, exchange| -> Result<_> {
                let Some(prepared) = exchange.request.as_ref() else {
                    return Ok(None);
                };
                if exchange.protocol != context.protocol
                    || exchange.native.endpoint != *context.endpoint
                    || !self
                        .lifecycle
                        .live_status(exchange.index, exchange.status)
                        .is_available()
                {
                    return Ok(None);
                }
                if context
                    .lane
                    .is_some_and(|lane| exchange.native.lane.as_deref() != Some(lane))
                    || !self.sessions.accepts(
                        exchange.protocol,
                        &exchange.native.endpoint,
                        exchange.native.lane.as_deref(),
                        context.session,
                    )
                {
                    return Ok(None);
                }
                let session_matches =
                    accepts_session(exchange.session_step.as_ref(), context.request_session);
                let session_unverified =
                    exchange.session_step == Some(ReplaySessionStep::Unverified);
                if !session_matches && !session_unverified {
                    return Ok(None);
                }
                let Some(request) = forms.matching(prepared, exchange)? else {
                    return Ok(None);
                };
                inspected += 1;
                ensure!(
                    inspected <= 16_384,
                    "native candidate comparison budget exceeded"
                );
                let comparison = compare_request(
                    exchange,
                    prepared,
                    request,
                    &context,
                    &clocks,
                    session_trace,
                )?;
                observe(exchange, &comparison)?;
                if !R::passed(&comparison) {
                    return Ok(None);
                }
                // An inconsistent identity binding rejects this candidate only.
                let Ok(new_mappings) = cost(exchange, &comparison) else {
                    return Ok(None);
                };
                if session_unverified {
                    unverified = true;
                    return Ok(None);
                }
                let exact_form = if track_exact
                    && new_mappings == 0
                    && R::projection(prepared)
                        .is_some_and(|source| source.exactly_matches(&request.projection))
                {
                    if std::ptr::eq(request, &forms.primary) {
                        ExactRequestForm::Primary
                    } else {
                        ExactRequestForm::Alternate
                    }
                } else {
                    ExactRequestForm::None
                };
                let deferred = R::has_deferred_findings(prepared, &comparison);
                let selected = Box::new(SelectedExchange {
                    index,
                    comparison,
                    new_mappings,
                    exact_form,
                });
                Ok(Some(if deferred {
                    Candidate::Deferred(selected)
                } else {
                    Candidate::Preferred(selected)
                }))
            },
            |index| self.lane_blocker(index),
        )?;
        Ok(match selected {
            PreferredMatch::Matched(selected) => {
                let index = selected.index;
                let new_mappings = selected.new_mappings;
                if let RequestPreference::Competing { head, cost } = preference
                    && (index != head || new_mappings >= cost)
                {
                    return Ok(Selection::NotFound);
                }
                if preference == RequestPreference::Ranked
                    && R::has_deferred_request_headers(&selected.comparison)
                    && self.wait_for_matching_request_headers(
                        index, &forms, &context, &clocks, &cost,
                    )?
                {
                    return Ok(Selection::NotFound);
                }
                if preference != RequestPreference::Normal
                    && new_mappings > 0
                    && let Some(later) = self.preferred_later_request(
                        index,
                        new_mappings,
                        &forms,
                        &context,
                        &clocks,
                        &cost,
                    )?
                {
                    // An exact later read may depend on an intervening write.
                    // Keep it on the existing read/receipt admission path.
                    if context.request.replay_read_keys().is_some()
                        && self.has_exact_nearby_request(
                            &self.exchanges[index],
                            &forms,
                            &context,
                            &clocks,
                            &cost,
                        )?
                    {
                        return Ok(Selection::NotFound);
                    }
                    return Ok(Selection::PreferLater {
                        current: selected,
                        later,
                    });
                }
                if session_trace
                    && new_mappings > 0
                    && (preference == RequestPreference::Normal
                        || context.request.replay_read_keys().is_some())
                    && self.has_closer_concurrent_request(
                        &self.exchanges[index],
                        &forms,
                        &context,
                        new_mappings,
                        &clocks,
                        &cost,
                    )?
                {
                    Selection::NotFound
                } else {
                    Selection::Matched(selected)
                }
            }
            PreferredMatch::LaneBlocked { candidate, blocker } => {
                Selection::LaneBlocked { candidate, blocker }
            }
            PreferredMatch::NotFound if unverified => Selection::SessionUnverified,
            PreferredMatch::NotFound => Selection::NotFound,
        })
    }
}
