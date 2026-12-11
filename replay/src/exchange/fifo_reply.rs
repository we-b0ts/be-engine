//! Match a predecessor of a real Source-head request on a FIFO connection.
use super::*;
use crate::{SourceEvent, early_reply::ReplyOrder};

impl<R: RuleRuntime> ExchangeInventory<R> {
    pub fn select_fifo_predecessor(
        &self,
        anchor: usize,
        head: SourceEvent,
        context: MatchContext<'_, R>,
        clocks: impl Fn(&PreparedExchange<R>) -> R::Context,
        validate: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<()>,
    ) -> Result<Option<(SelectedExchange<R::Comparison>, EarlyReplyClaim)>> {
        let forms = RequestForms::new(
            context.request,
            None,
            context.request_projection,
            &self.tasks,
        )?;
        let candidates = self.request_candidates(&context, ScopePartition::Run, &forms)?;
        let mut best = None;
        let mut best_rank = None;
        for index in candidates.after(anchor).take(128) {
            let exchange = &self.exchanges[index];
            if exchange.session_step.is_some()
                || !self
                    .lifecycle
                    .live_status(index, exchange.status)
                    .is_available()
                || !self.source_lane_ready(index)
                || !self.sessions.accepts(
                    context.protocol,
                    context.endpoint,
                    exchange.native.lane.as_deref(),
                    None,
                )
                || !exchange
                    .source
                    .capture
                    .as_ref()
                    .is_some_and(|source| source.semantic_required)
            {
                continue;
            }
            let Some(prepared) = &exchange.request else {
                continue;
            };
            let Some(form) = forms.matching(prepared, exchange)? else {
                continue;
            };
            let comparison = compare_request(exchange, prepared, form, &context, &clocks, true)?;
            if !R::passed(&comparison) || validate(exchange, &comparison).is_err() {
                continue;
            }
            let exact = R::projection(prepared)
                .is_some_and(|source| source.exactly_matches(&form.projection));
            let rank = (
                !exact,
                R::has_deferred_findings(prepared, &comparison),
                R::inferred_identity_count(&comparison),
            );
            if best_rank.is_some_and(|current| current <= rank) {
                continue;
            }
            let Some(reply) = self
                .lifecycle
                .sequence
                .plan_early_reply(index.try_into()?, ReplyOrder::Fifo)
            else {
                continue;
            };
            best = Some((
                SelectedExchange {
                    index,
                    comparison,
                    new_mappings: 0,
                    exact_form: ExactRequestForm::None,
                },
                EarlyReplyClaim { index, reply },
            ));
            best_rank = Some(rank);
            if exact {
                break;
            }
        }
        if best.is_none() {
            self.lifecycle.sequence.request_early_read_window(head);
        }
        Ok(best)
    }
}
