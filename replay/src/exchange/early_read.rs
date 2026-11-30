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
        if !self.can_cross_independent_read(head.index, head, &keys) {
            return Ok(None);
        }
        let forms = RequestForms::new(context.request, None)?;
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
                let Some(reply) = self.lifecycle.sequence.plan_early_reply(
                    u64::try_from(candidate.index)?,
                    |event| {
                        usize::try_from(event.dependency_sequence)
                            .ok()
                            .is_some_and(|index| {
                                self.can_cross_independent_read(index, candidate, &keys)
                            })
                    },
                ) else {
                    return Ok(None);
                };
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

    fn can_cross_independent_read(
        &self,
        index: usize,
        candidate: &PreparedExchange<R>,
        keys: &ReplayReadKeys<'_>,
    ) -> bool {
        let Some(earlier) = self.exchanges.get(index) else {
            return false;
        };
        if earlier.protocol != candidate.protocol
            || earlier.native.endpoint != candidate.native.endpoint
            || !earlier.source.source.is_run_owned()
            || earlier.session_step.is_some()
        {
            return false;
        }
        match &earlier.native.input {
            RecordedInput::Request(request) => request.replay_read_keys().is_some_and(|other| {
                other.namespace != keys.namespace
                    || !keys.keys.iter().any(|key| other.keys.contains(key))
            }),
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
