//! Recover a pending exact read when independent Source requests block progress.
use super::request_order::MAX_LATER_REQUEST_CANDIDATES;
use super::*;
use crate::{
    SourceEvent,
    early_reply::{MAX_SOURCE_GAP_MICROS, ReplyOrder},
};
use std::collections::HashSet;

impl<R: RuleRuntime> ExchangeInventory<R> {
    pub fn select_stalled_read(
        &self,
        head: SourceEvent,
        context: MatchContext<'_, R>,
        clocks: impl Fn(&PreparedExchange<R>) -> R::Context,
        validate: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<()>,
    ) -> Result<Option<(SelectedExchange<R::Comparison>, EarlyReplyClaim)>> {
        if context.session.is_some() || context.lane.is_some() || !is_read(context.request) {
            return Ok(None);
        }
        let sequence = &self.lifecycle.sequence;
        let Some(window) = sequence
            .stalled_read_window(head)
            .filter(|window| !window.refilling)
        else {
            return Ok(None);
        };
        let forms = RequestForms::new(context.request, context.request_session)?;
        let candidates = self.request_candidates(&context, ScopePartition::Run, &forms)?;
        for index in candidates
            .after(usize::try_from(head.sequence)?)
            .take_while(|&index| index <= window.end)
            .take(MAX_LATER_REQUEST_CANDIDATES)
        {
            let candidate = &self.exchanges[index];
            let (Some(lane), Some(prepared)) = (&candidate.native.lane, &candidate.request) else {
                continue;
            };
            if !eligible(candidate)
                || !self
                    .lifecycle
                    .live_status(index, candidate.status)
                    .is_available()
                || !accepts_session(candidate.session_step.as_ref(), context.request_session)
                || !self
                    .sessions
                    .accepts(context.protocol, context.endpoint, Some(lane), None)
                || !self.lane_deliveries_complete(index)
            {
                continue;
            }
            let (Some(source), Some(form)) = (
                R::projection(prepared),
                forms.matching(prepared, candidate)?,
            ) else {
                continue;
            };
            if !source.exactly_matches(&form.projection) {
                continue;
            }
            let Some(reply) =
                sequence.plan_early_reply(u64::try_from(index)?, ReplyOrder::StalledRead)
            else {
                continue;
            };
            if reply.head != head || !self.stalled_read_proven(candidate, &reply, window.end)? {
                continue;
            }
            let comparison =
                R::compare(prepared, form.message, clocks(candidate), context.metadata)?;
            if !R::passed(&comparison)
                || R::inferred_identity_count(&comparison) != 0
                || R::has_deferred_findings(prepared, &comparison)
                || validate(candidate, &comparison).is_err()
            {
                continue;
            }
            return Ok(Some((
                SelectedExchange {
                    index,
                    comparison,
                    new_mappings: 0,
                },
                EarlyReplyClaim { index, reply },
            )));
        }
        Ok(None)
    }

    pub fn reserve_stalled_read_reply(
        &self,
        index: usize,
        claim: &crate::SequenceClaim,
        delivery_ready: impl FnOnce() -> bool,
    ) -> Result<bool> {
        let Some(reply) = claim.plan_admitted_early_reply(ReplyOrder::StalledRead) else {
            return Ok(false);
        };
        let head = reply.head;
        let Some(window) = self
            .lifecycle
            .sequence
            .stalled_read_window(head)
            .filter(|window| !window.refilling)
        else {
            return Ok(false);
        };
        let candidate = &self.exchanges[index];
        if !eligible(candidate)
            || !self.lane_deliveries_complete(index)
            || !self.stalled_read_proven(candidate, &reply, window.end)?
            || !delivery_ready()
            || !claim.reserve_admitted_early_reply(reply)?
        {
            return Ok(false);
        }
        tracing::info!(
            blocked_seq = head.sequence,
            reply_to_seq = index,
            protocol = candidate.protocol.as_str(),
            "released an equivalent read reply while waiting for a request"
        );
        Ok(true)
    }

    fn stalled_read_proven(
        &self,
        candidate: &PreparedExchange<R>,
        reply: &EarlyReply,
        through: usize,
    ) -> Result<bool> {
        let Some(prepared) = candidate.request.as_ref() else {
            return Ok(false);
        };
        let (Some(capture), Some(projection), Some(result)) = (
            candidate.source.capture.as_ref(),
            R::projection(prepared),
            read_witness::read_result(&candidate.native.response)?,
        ) else {
            return Ok(false);
        };
        let prior =
            self.read_witnesses
                .stalled_equivalent(candidate, projection, result.as_ref())?;
        if prior == Some(false) {
            return Ok(false);
        }
        let key = CandidateKey {
            scope: ScopePartition::Run,
            protocol: candidate.protocol,
            endpoint: candidate.native.endpoint.clone(),
            structure: serde_json::to_vec(R::indexed_structure(prepared))?,
        };
        let from = candidate
            .index
            .min(usize::try_from(reply.head.sequence)?)
            .saturating_sub(1);
        let postings = self.candidates.lookup(&key);
        let mut siblings = postings.after(from).take_while(|&index| index <= through);
        let mut equivalent = HashSet::new();
        for index in siblings.by_ref().take(MAX_LATER_REQUEST_CANDIDATES) {
            let other = &self.exchanges[index];
            if other.native.lane == candidate.native.lane
                || !eligible(other)
                || !other.source.capture.as_ref().is_some_and(|other_capture| {
                    other_capture.process_epoch == capture.process_epoch
                        && other_capture.phase == capture.phase
                        && nearby_reads(
                            other_capture.started_at.timestamp_micros(),
                            capture.started_at.timestamp_micros(),
                        )
                })
                || !other
                    .request
                    .as_ref()
                    .and_then(R::projection)
                    .is_some_and(|request| projection.exactly_matches(request))
            {
                continue;
            }
            if !read_witness::read_result(&other.native.response)?.is_some_and(|other_result| {
                result.replay_equivalent_stalled_read_result(other_result.as_ref())
            }) {
                return Ok(false);
            }
            if self.lane_deliveries_complete(index) {
                equivalent.insert(u64::try_from(index)?);
            }
        }
        if siblings.next().is_some() || (prior != Some(true) && equivalent.is_empty()) {
            return Ok(false);
        }
        if let Some(&dependency) = reply.crossed.iter().find(|&&dependency| {
            !equivalent.contains(&dependency)
                && !self.concurrent_read_can_cross(candidate, dependency)
        }) {
            tracing::debug!(
                head = reply.head.sequence,
                candidate = candidate.index,
                barrier = dependency,
                "stalled read reached a dependency barrier"
            );
            return Ok(false);
        }
        Ok(true)
    }
}

fn is_read(request: &dyn ProtocolMessage) -> bool {
    request.replay_read_keys().is_some() || request.replay_is_concurrent_read()
}

fn eligible<R: RuleRuntime>(exchange: &PreparedExchange<R>) -> bool {
    exchange.source.source.is_run_owned()
        && exchange.native.lane.is_some()
        && exchange
            .source
            .capture
            .as_ref()
            .is_some_and(|capture| capture.semantic_required)
        && matches!(
            exchange.session_step,
            None | Some(ReplaySessionStep::ImplicitStart)
        )
        && (exchange.is_concurrent_read()
            || exchange
                .native
                .request()
                .is_some_and(|request| request.replay_read_keys().is_some()))
}

pub(super) fn nearby_reads(a: i64, b: i64) -> bool {
    a.abs_diff(b) <= MAX_SOURCE_GAP_MICROS
}
