//! Exact reads on independent Source lanes can share one Target connection.
use super::*;
use crate::{EventKind, SourceEvent, early_reply::EarlyReply};
use traffic_protocol::{connection::RecordedInput, message::ReplayReadKeys};

pub struct EarlyReadClaim {
    index: usize,
    reply: EarlyReply,
}

impl<R: RuleRuntime> ExchangeInventory<R> {
    pub fn select_early_read(
        &self,
        head: SourceEvent,
        context: MatchContext<'_, R>,
        clocks: impl Fn(&PreparedExchange<R>) -> R::Context,
        validate: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<()>,
    ) -> Result<Option<(SelectedExchange<R::Comparison>, EarlyReadClaim)>> {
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
        let Some(head) = usize::try_from(head.dependency_sequence)
            .ok()
            .and_then(|index| self.exchanges.get(index))
            .filter(|source| {
                source.protocol == context.protocol && source.native.endpoint == *context.endpoint
            })
        else {
            return Ok(None);
        };
        if !Self::can_cross_read(head, context.protocol, &keys) {
            return Ok(None);
        }
        let forms = RequestForms::new(context.request, None)?;
        let mut crossings = HashMap::from([(head.index, true)]);
        let found = self.find_nearby_exact_request(
            head,
            &forms,
            &context,
            |candidate, prepared, request| {
                if !R::projection(prepared)
                    .is_some_and(|source| source.exactly_matches(&forms.primary.projection))
                    || candidate
                        .native
                        .request()
                        .and_then(ProtocolMessage::replay_read_keys)
                        .is_none()
                    || self
                        .lanes
                        .blocker(candidate.index, |prior| {
                            let prior = &self.exchanges[prior];
                            !self
                                .lifecycle
                                .live_status(prior.index, prior.status)
                                .is_consumed()
                        })
                        .is_some()
                {
                    return Ok(None);
                }
                let Some(reply) = self
                    .lifecycle
                    .sequence
                    .plan_early_reply(u64::try_from(candidate.index)?)
                else {
                    return Ok(None);
                };
                if !reply.crossed.iter().all(|&dependency| {
                    usize::try_from(dependency).ok().is_some_and(|index| {
                        *crossings.entry(index).or_insert_with(|| {
                            self.exchanges.get(index).is_some_and(|earlier| {
                                Self::can_cross_read(earlier, context.protocol, &keys)
                            })
                        })
                    })
                }) {
                    return Ok(None);
                }
                let comparison =
                    R::compare(prepared, request, clocks(candidate), context.metadata)?;
                if !R::passed(&comparison)
                    || R::inferred_identity_count(&comparison) != 0
                    || R::has_deferred_findings(prepared, &comparison)
                    || validate(candidate, &comparison).is_err()
                {
                    return Ok(None);
                }
                let index = candidate.index;
                Ok(Some((
                    SelectedExchange { index, comparison },
                    EarlyReadClaim { index, reply },
                )))
            },
        )?;
        Ok(found.map(|(_, selected)| selected))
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
                request.replay_read_only()
            }
            RecordedInput::Request(request) => {
                earlier.session_step.is_none()
                    && request.replay_read_keys().is_some_and(|other| {
                        other.namespace != keys.namespace
                            || !keys.keys.iter().any(|key| other.keys.contains(key))
                    })
            }
            RecordedInput::Emission {
                allows_independent_reads,
                ..
            } => *allows_independent_reads,
        }
    }

    pub fn claim_early_read(&mut self, claim: EarlyReadClaim) -> Result<ClaimTicket> {
        let exchange = &mut self.exchanges[claim.index];
        self.lifecycle
            .claim_early_reply(claim.index, &mut exchange.status, claim.reply)
    }
}
