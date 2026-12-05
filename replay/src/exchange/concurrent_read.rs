//! Advance the next read on another Source connection while the head request was in flight.
use super::request_order::ExactRequestWindow;
use super::*;
use crate::{
    EventKind, SourceEvent,
    early_reply::{ReplyOrder, STALLED_READ_SOURCE_WINDOW_MICROS},
};
use traffic_protocol::connection::RecordedInput;

impl<R: RuleRuntime> PreparedExchange<R> {
    pub(super) fn is_concurrent_read(&self) -> bool {
        *self.concurrent_read.get_or_init(|| {
            self.native
                .request()
                .is_some_and(ProtocolMessage::replay_is_concurrent_read)
        })
    }
}

impl<R: RuleRuntime> ExchangeInventory<R> {
    pub fn select_concurrent_read(
        &self,
        head: SourceEvent,
        context: MatchContext<'_, R>,
        clocks: impl Fn(&PreparedExchange<R>) -> R::Context,
        validate: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<()>,
    ) -> Result<Option<(SelectedExchange<R::Comparison>, EarlyReplyClaim)>> {
        if head.kind != EventKind::Request
            || context.session.is_some()
            || context.lane.is_some()
            || !accepts_session(None, context.request_session)
        {
            return Ok(None);
        }
        let Some(blocked) = self
            .exchanges
            .get(usize::try_from(head.dependency_sequence)?)
            .filter(|exchange| {
                exchange.protocol == context.protocol
                    && &exchange.native.endpoint == context.endpoint
                    && exchange.source.source.is_run_owned()
                    && exchange.session_step.is_none()
                    && exchange.native.lane.is_some()
            })
        else {
            return Ok(None);
        };
        let sequence = &self.lifecycle.sequence;
        let Some(window) = sequence.concurrent_read_window(head) else {
            return Ok(None);
        };
        if !blocked.is_concurrent_read() || !self.lane_deliveries_complete(blocked.index) {
            return Ok(None);
        }
        let forms = RequestForms::new(context.request, context.request_session)?;
        let mut need_output = false;
        let mut selected: Option<(SelectedExchange<R::Comparison>, EarlyReplyClaim)> = None;
        let ambiguous = self.find_exact_request(
            blocked,
            &forms,
            &context,
            ExactRequestWindow::Concurrent {
                through: window.end,
            },
            |candidate, prepared, request| {
                let index = candidate.index;
                if candidate.native.lane == blocked.native.lane
                    || !candidate.source.source.is_run_owned()
                    || !candidate.is_concurrent_read()
                    || !context.request.replay_is_concurrent_read()
                    || !self.lane_deliveries_complete(index)
                {
                    return Ok(None);
                }
                let Some(reply) =
                    sequence.plan_early_reply(index.try_into()?, ReplyOrder::ConcurrentRead)
                else {
                    need_output = true;
                    return Ok(None);
                };
                if !reply
                    .crossed
                    .iter()
                    .all(|&other| self.concurrent_read_can_cross(candidate, other))
                {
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
                // Two ready connections may have issued the very same read.
                // Both possible attributions must yield the same complete reply.
                if !self.read_witnesses.compatible(blocked, candidate)? {
                    return Ok(Some(()));
                }
                if let Some((first, _)) = &selected {
                    if !read_witness::equivalent_results(
                        &self.exchanges[first.index].native.response,
                        &candidate.native.response,
                    )? {
                        return Ok(Some(()));
                    }
                } else {
                    selected = Some((
                        SelectedExchange {
                            index,
                            comparison,
                            new_mappings: 0,
                        },
                        EarlyReplyClaim { index, reply },
                    ));
                }
                Ok(None)
            },
        )?;
        if ambiguous.is_some() {
            return Ok(None);
        }
        if need_output || window.refilling {
            if selected.is_some() || context.request.replay_is_concurrent_read() {
                sequence.request_early_read_window(head);
            }
            return Ok(None);
        }
        Ok(selected)
    }

    pub(super) fn admitted_concurrent_read_can_reply(
        &self,
        candidate: &PreparedExchange<R>,
        reply: &EarlyReply,
    ) -> Result<bool> {
        let Some(blocked) = self
            .exchanges
            .get(usize::try_from(reply.head.dependency_sequence)?)
        else {
            return Ok(false);
        };
        // At this frontier the admitted request and the blocked request
        // overlapped in Source. Either Target wire may have sent the first
        // copy of an identical read, so check the results after its receipt.
        if !self.lane_deliveries_complete(blocked.index)
            || !self.lane_deliveries_complete(candidate.index)
            || !reply
                .crossed
                .iter()
                .all(|&other| self.concurrent_read_can_cross(candidate, other))
        {
            return Ok(false);
        }
        self.read_witnesses.compatible(blocked, candidate)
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
        let candidate = &self.exchanges[index];
        let Some(blocked) = self
            .exchanges
            .get(usize::try_from(reply.head.dependency_sequence)?)
        else {
            return Ok(false);
        };
        if !self.lane_deliveries_complete(index)
            || !self.equivalent_stalled_reads(candidate, blocked)?
        {
            return Ok(false);
        }
        for &dependency in &reply.crossed {
            if dependency == reply.head.dependency_sequence
                || self.concurrent_read_can_cross(candidate, dependency)
            {
                continue;
            }
            let Some(other) = self.exchanges.get(usize::try_from(dependency)?) else {
                return Ok(false);
            };
            if !self.equivalent_stalled_reads(candidate, other)? {
                return Ok(false);
            }
        }
        let head = reply.head.sequence;
        if !delivery_ready() || !claim.reserve_admitted_early_reply(reply)? {
            return Ok(false);
        }
        tracing::info!(
            blocked_seq = head,
            reply_to_seq = candidate
                .source
                .capture
                .as_ref()
                .map(|capture| capture.sequence),
            protocol = candidate.protocol.as_str(),
            "released an equivalent read reply while waiting for a request"
        );
        Ok(true)
    }

    fn equivalent_stalled_reads(
        &self,
        candidate: &PreparedExchange<R>,
        other: &PreparedExchange<R>,
    ) -> Result<bool> {
        let (Some(lane), Some(other_lane), Some(capture), Some(other_capture)) = (
            &candidate.native.lane,
            &other.native.lane,
            &candidate.source.capture,
            &other.source.capture,
        ) else {
            return Ok(false);
        };
        if lane == other_lane
            || candidate.protocol != other.protocol
            || candidate.native.endpoint != other.native.endpoint
            || capture.process_epoch != other_capture.process_epoch
            || capture.phase != other_capture.phase
            || !capture.semantic_required
            || !other_capture.semantic_required
            || !other.source.source.is_run_owned()
            || !matches!(
                other.session_step,
                None | Some(ReplaySessionStep::ImplicitStart)
            )
            || !other_capture
                .started_at
                .signed_duration_since(capture.started_at)
                .num_microseconds()
                .is_some_and(|gap| (0..=STALLED_READ_SOURCE_WINDOW_MICROS as i64).contains(&gap))
            || !self.lane_deliveries_complete(other.index)
        {
            return Ok(false);
        }
        let (Some(request), Some(other_request)) = (
            candidate.request.as_ref().and_then(R::projection),
            other.request.as_ref().and_then(R::projection),
        ) else {
            return Ok(false);
        };
        if !request.exactly_matches(other_request) {
            return Ok(false);
        }
        let (Some(result), Some(other_result)) = (
            read_witness::read_result(&candidate.native.response)?,
            read_witness::read_result(&other.native.response)?,
        ) else {
            return Ok(false);
        };
        Ok(result.replay_equivalent_stalled_read_result(other_result.as_ref()))
    }

    fn lane_deliveries_complete(&self, index: usize) -> bool {
        self.lanes
            .blocker(index, |prior| {
                !self
                    .lifecycle
                    .live_status(prior, self.exchanges[prior].status)
                    .is_consumed()
            })
            .is_none()
    }

    fn concurrent_read_can_cross(&self, candidate: &PreparedExchange<R>, dependency: u64) -> bool {
        let Some(other) = usize::try_from(dependency)
            .ok()
            .and_then(|index| self.exchanges.get(index))
        else {
            return false;
        };
        if !other.source.source.is_run_owned() || other.session_step.is_some() {
            return false;
        }
        match &other.native.input {
            RecordedInput::Emission {
                allows_independent_reads,
                ..
            } => *allows_independent_reads,
            RecordedInput::Request(request) => {
                // A proven native storage operation cannot affect a read on
                // a different protocol's isolated storage. Its own output
                // still has to be written at the original Source boundary.
                let isolated_storage = other.protocol != candidate.protocol
                    && request.replay_has_isolated_storage()
                    && candidate
                        .native
                        .request()
                        .is_some_and(ProtocolMessage::replay_has_isolated_storage);
                other.native.lane.is_some()
                    && (other.protocol != candidate.protocol
                        || other.native.endpoint != candidate.native.endpoint
                        || other.native.lane != candidate.native.lane)
                    && self.sessions.accepts(
                        other.protocol,
                        &other.native.endpoint,
                        other.native.lane.as_deref(),
                        None,
                    )
                    && (other.is_concurrent_read() || isolated_storage)
            }
        }
    }
}
