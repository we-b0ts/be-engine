//! Exact reads can advance a pooled wire without advancing the Source frontier.
use super::request_order::ExactRequestWindow;
use super::*;
use crate::{EventKind, SourceEvent, early_reply::ReplyOrder};

#[derive(Debug, Default)]
pub struct AdmittedRead {
    pub early: bool,
    pub after_stall: bool,
}
use traffic_protocol::{connection::RecordedInput, message::ReplayReadKeys};

impl<R: RuleRuntime> ExchangeInventory<R> {
    pub fn select_early_read(
        &self,
        head: SourceEvent,
        context: MatchContext<'_, R>,
        clocks: impl Fn(&PreparedExchange<R>) -> R::Context,
        validate: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<()>,
    ) -> Result<Option<(SelectedExchange<R::Comparison>, EarlyReplyClaim)>> {
        if head.kind != EventKind::Request
            || context.session.is_some()
            || context.request_session.is_some()
            || context.lane.is_some()
        {
            return Ok(None);
        }
        let Some(keys) = context.request.replay_read_keys() else {
            return Ok(None);
        };
        let Some(head_exchange) = usize::try_from(head.dependency_sequence)
            .ok()
            .and_then(|index| self.exchanges.get(index))
            .filter(|source| {
                source.protocol == context.protocol && source.native.endpoint == *context.endpoint
            })
        else {
            return Ok(None);
        };
        if !Self::can_cross_read(head_exchange, context.protocol, &keys) {
            return Ok(None);
        }
        let forms = RequestForms::new(context.request, None)?;
        let mut crossings = HashMap::from([(u64::try_from(head_exchange.index)?, true)]);
        let found = self.find_exact_request(
            head_exchange,
            &forms,
            &context,
            ExactRequestWindow::EarlyRead,
            |candidate, prepared, request| {
                if !R::projection(prepared)
                    .is_some_and(|source| source.exactly_matches(&forms.primary.projection))
                    || candidate
                        .native
                        .request()
                        .and_then(ProtocolMessage::replay_read_keys)
                        .is_none()
                {
                    return Ok(None);
                }
                let Some(reply) = self
                    .lifecycle
                    .sequence
                    .plan_early_reply(u64::try_from(candidate.index)?, ReplyOrder::IndependentRead)
                else {
                    return Ok(None);
                };
                if let Some(dependency) = reply.crossed.iter().copied().find(|&dependency| {
                    !*crossings.entry(dependency).or_insert_with(|| {
                        self.can_cross_dependency(dependency, context.protocol, &keys)
                    })
                }) {
                    tracing::debug!(
                        head = head.sequence,
                        candidate = candidate.index,
                        barrier = dependency,
                        "exact early read reached a dependency barrier"
                    );
                    return Ok(None);
                }
                let comparison =
                    R::compare(prepared, request, clocks(candidate), context.metadata)?;
                if !R::passed(&comparison)
                    || R::inferred_identity_count(&comparison) != 0
                    || R::has_deferred_findings(prepared, &comparison)
                    || validate(candidate, &comparison).is_err()
                {
                    tracing::debug!(
                        head = head.sequence,
                        candidate = candidate.index,
                        "exact early read failed request validation"
                    );
                    return Ok(None);
                }
                let index = candidate.index;
                Ok(Some((
                    SelectedExchange {
                        index,
                        comparison,
                        new_mappings: 0,
                    },
                    EarlyReplyClaim { index, reply },
                )))
            },
        )?;
        if found.is_none() {
            self.lifecycle.sequence.request_early_read_window(head);
        }
        Ok(found.map(|(_, selected)| selected))
    }

    pub fn exact_admitted_read(
        &self,
        selected: &SelectedExchange<R::Comparison>,
        context: &MatchContext<'_, R>,
    ) -> Result<AdmittedRead> {
        let exchange = &self.exchanges[selected.index];
        if context.session.is_some()
            || context.lane.is_some()
            || !exchange.source.source.is_run_owned()
            || exchange.native.lane.is_none()
            || selected.new_mappings != 0
            || R::inferred_identity_count(&selected.comparison) != 0
            || !matches!(
                exchange.session_step,
                None | Some(ReplaySessionStep::ImplicitStart)
            )
        {
            return Ok(AdmittedRead::default());
        }
        let (Some(request), Some(prepared)) = (exchange.native.request(), &exchange.request) else {
            return Ok(AdmittedRead::default());
        };
        let Some(source) = R::projection(prepared) else {
            return Ok(AdmittedRead::default());
        };
        if R::has_deferred_findings(prepared, &selected.comparison) {
            return Ok(AdmittedRead::default());
        }
        if request.replay_read_keys().is_some() {
            let exact = exchange.session_step.is_none()
                && context.request_session.is_none()
                && context.request.replay_read_keys().is_some()
                && source.exactly_matches(&context.request.project()?);
            return Ok(AdmittedRead {
                early: exact,
                after_stall: exact,
            });
        }
        if !accepts_session(exchange.session_step.as_ref(), context.request_session)
            || !exchange.is_concurrent_read()
            || !context.request.replay_is_concurrent_read()
        {
            return Ok(AdmittedRead::default());
        }
        let forms = RequestForms::new(context.request, context.request_session)?;
        let exact = forms
            .matching(prepared, exchange)?
            .is_some_and(|form| source.exactly_matches(&form.projection));
        Ok(AdmittedRead {
            early: exact && exchange.session_step.is_none(),
            after_stall: exact,
        })
    }

    pub fn reserve_admitted_read_reply(
        &self,
        index: usize,
        claim: &crate::SequenceClaim,
        delivery_ready: impl FnOnce() -> bool,
    ) -> Result<bool> {
        let exchange = &self.exchanges[index];
        let keys = exchange
            .native
            .request()
            .and_then(ProtocolMessage::replay_read_keys);
        let order = if keys.is_some() {
            ReplyOrder::IndependentRead
        } else {
            ReplyOrder::ConcurrentRead
        };
        let Some(reply) = claim.plan_admitted_early_reply(order) else {
            return Ok(false);
        };
        let can_reply = if let Some(keys) = keys {
            reply
                .crossed
                .iter()
                .all(|&dependency| self.can_cross_dependency(dependency, exchange.protocol, &keys))
        } else {
            self.admitted_concurrent_read_can_reply(exchange, &reply)?
        };
        if !can_reply || !delivery_ready() {
            return Ok(false);
        }
        let head = reply.head.sequence;
        if !claim.reserve_admitted_early_reply(reply)? {
            return Ok(false);
        }
        tracing::debug!(
            head,
            dependency = index,
            protocol = exchange.protocol.as_str(),
            ?order,
            "reserve reply for an admitted read"
        );
        Ok(true)
    }

    fn can_cross_dependency(
        &self,
        dependency: u64,
        protocol: ProtocolId,
        keys: &ReplayReadKeys<'_>,
    ) -> bool {
        usize::try_from(dependency)
            .ok()
            .and_then(|index| self.exchanges.get(index))
            .is_some_and(|earlier| Self::can_cross_read(earlier, protocol, keys))
    }

    fn can_cross_read(
        earlier: &PreparedExchange<R>,
        protocol: ProtocolId,
        keys: &ReplayReadKeys<'_>,
    ) -> bool {
        if !earlier.source.source.is_run_owned() {
            return false;
        }
        match &earlier.native.input {
            RecordedInput::Request(request) if earlier.protocol != protocol => {
                request.replay_has_isolated_storage()
            }
            RecordedInput::Request(request) => {
                earlier.session_step.is_none()
                    && (request.replay_can_pass_with_read(keys)
                        || request.replay_writes_single_cache_key()
                            && earlier.request.as_ref().is_some_and(|prepared| {
                                keys.keys
                                    .iter()
                                    .all(|key| R::excludes_cache_key(prepared, key))
                            }))
            }
            RecordedInput::Emission {
                allows_independent_reads,
                ..
            } => *allows_independent_reads,
        }
    }
}
