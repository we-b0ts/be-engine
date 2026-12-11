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

    fn select_with_cost(
        &self,
        context: MatchContext<'_, R>,
        clocks: impl Fn(&PreparedExchange<R>) -> R::Context,
        cost: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<usize>,
        observe: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<()>,
        preference: RequestPreference,
    ) -> Result<Selection<R::Comparison>> {
        let case = self.lifecycle.sequence.expected_in(ReplaySource::Case);
        let run = self.lifecycle.sequence.expected_in(ReplaySource::Startup);
        let session_trace = self.lifecycle.sequence.is_session_trace();
        let track_exact = preference == RequestPreference::Ranked
            && self.lifecycle.sequence.allows_stalled_replies();
        let forms = RequestForms::new(
            context.request,
            context.request_session,
            context.request_projection,
            &self.tasks,
        )?;
        let case = match case {
            Some(expected) => CandidateCursor::new(expected),
            None => self.request_candidates(
                &context,
                ScopePartition::new(ReplaySource::Case, context.active_case),
                &forms,
            )?,
        };
        let run = match run {
            Some(expected) => CandidateCursor::new(expected),
            None => self.request_candidates(&context, ScopePartition::Run, &forms)?,
        };
        let previews = RefCell::new(HashMap::new());
        let failed = RefCell::new(None);
        let inspected = std::cell::Cell::new(0_usize);
        let unverified = std::cell::Cell::new(false);
        let selected = preferred_match_indexed_with_priority(
            &self.exchanges,
            context.active_case,
            case,
            run,
            |exchange, _| {
                let Some(prepared) = exchange.request.as_ref() else {
                    return false;
                };
                if exchange.protocol != context.protocol
                    || exchange.native.endpoint != *context.endpoint
                    || !self
                        .lifecycle
                        .live_status(exchange.index, exchange.status)
                        .is_available()
                {
                    return false;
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
                    return false;
                }
                let session_matches =
                    accepts_session(exchange.session_step.as_ref(), context.request_session);
                let session_unverified =
                    exchange.session_step == Some(ReplaySessionStep::Unverified);
                if !session_matches && !session_unverified {
                    return false;
                }
                let request = match forms.matching(prepared, exchange) {
                    Ok(Some(request)) => request,
                    Ok(None) => return false,
                    Err(error) => {
                        *failed.borrow_mut() = Some(error);
                        return false;
                    }
                };
                inspected.set(inspected.get() + 1);
                if inspected.get() > 16_384 {
                    *failed.borrow_mut() = Some(anyhow::anyhow!(
                        "native candidate comparison budget exceeded"
                    ));
                    return false;
                }
                match compare_request(
                    exchange,
                    prepared,
                    request,
                    &context,
                    &clocks,
                    session_trace,
                ) {
                    Ok(comparison) => {
                        if let Err(error) = observe(exchange, &comparison) {
                            *failed.borrow_mut() = Some(error);
                            return false;
                        }
                        if R::passed(&comparison)
                            && let Ok(new_mappings) = cost(exchange, &comparison)
                        {
                            if session_unverified {
                                unverified.set(true);
                                return false;
                            }
                            previews
                                .borrow_mut()
                                .insert(exchange.index, (comparison, new_mappings, request));
                            true
                        } else {
                            false
                        }
                    }
                    Err(error) => {
                        *failed.borrow_mut() = Some(error);
                        false
                    }
                }
            },
            |exchange| {
                !R::has_deferred_findings(
                    exchange
                        .request
                        .as_ref()
                        .expect("compared exchange request"),
                    &previews
                        .borrow()
                        .get(&exchange.index)
                        .expect("compared exchange")
                        .0,
                )
            },
            |index| self.lane_blocker(index),
        );
        if let Some(error) = failed.into_inner() {
            return Err(error);
        }
        Ok(match selected {
            PreferredMatch::Matched(index) => {
                let (comparison, new_mappings, request) = previews
                    .into_inner()
                    .remove(&index)
                    .context("selected native comparison absent")?;
                if let RequestPreference::Competing { head, cost } = preference
                    && (index != head || new_mappings >= cost)
                {
                    return Ok(Selection::NotFound);
                }
                if preference == RequestPreference::Ranked
                    && R::has_deferred_request_headers(&comparison)
                    && self.wait_for_matching_request_headers(
                        index, &forms, &context, &clocks, &cost,
                    )?
                {
                    return Ok(Selection::NotFound);
                }
                let selected = || {
                    let exact_form = if track_exact
                        && new_mappings == 0
                        && self.exchanges[index]
                            .request
                            .as_ref()
                            .and_then(R::projection)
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
                    Box::new(SelectedExchange {
                        index,
                        comparison,
                        new_mappings,
                        exact_form,
                    })
                };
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
                        current: selected(),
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
                    Selection::Matched(selected())
                }
            }
            PreferredMatch::LaneBlocked { candidate, blocker } => {
                Selection::LaneBlocked { candidate, blocker }
            }
            PreferredMatch::NotFound if unverified.get() => Selection::SessionUnverified,
            PreferredMatch::NotFound => Selection::NotFound,
        })
    }
}
