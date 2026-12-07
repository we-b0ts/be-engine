//! Release an exact duplicate dependency request when the Source frontier stalls.
use super::request_order::MAX_LATER_REQUEST_CANDIDATES;
use super::*;
use crate::{
    SourceEvent,
    early_reply::{MAX_EVENTS, MAX_SOURCE_GAP_MICROS, ReplyOrder},
};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use traffic_model::recording::CapturePhase;
use traffic_protocol::message::ScalarEncoding;

#[derive(Default)]
pub(super) struct CompletedRequests {
    entries: VecDeque<CompletedRequest>,
}

struct CompletedRequest {
    fingerprint: [u8; 32],
    protocol: ProtocolId,
    endpoint: Endpoint,
    index: usize,
    process_epoch: Uuid,
    phase: CapturePhase,
    started_micros: i64,
}

impl CompletedRequests {
    pub(super) fn remember<R: RuleRuntime>(&mut self, exchange: &PreparedExchange<R>) {
        let (Some(capture), Some(projection)) = (
            exchange.source.capture.as_ref(),
            exchange.request.as_ref().and_then(R::projection),
        ) else {
            return;
        };
        if !eligible(exchange) {
            return;
        }
        if self.entries.len() == MAX_EVENTS {
            self.entries.pop_front();
        }
        self.entries.push_back(CompletedRequest {
            fingerprint: request_fingerprint(projection),
            protocol: exchange.protocol,
            endpoint: exchange.native.endpoint.clone(),
            index: exchange.index,
            process_epoch: capture.process_epoch,
            phase: capture.phase,
            started_micros: capture.started_at.timestamp_micros(),
        });
    }

    fn contains<R: RuleRuntime>(
        &self,
        candidate: &PreparedExchange<R>,
        capture: &CaptureMetadata,
        projection: &ProjectedMessage,
    ) -> bool {
        let fingerprint = request_fingerprint(projection);
        self.entries.iter().rev().any(|prior| {
            prior.index != candidate.index
                && prior.fingerprint == fingerprint
                && prior.protocol == candidate.protocol
                && prior.endpoint == candidate.native.endpoint
                && prior.process_epoch == capture.process_epoch
                && prior.phase == capture.phase
                && nearby_requests(prior.started_micros, capture.started_at.timestamp_micros())
        })
    }
}

fn request_fingerprint(projection: &ProjectedMessage) -> [u8; 32] {
    let mut hash = Sha256::new();
    let mut field = |bytes: &[u8]| {
        hash.update(bytes.len().to_le_bytes());
        hash.update(bytes);
    };
    field(projection.structure.to_string().as_bytes());
    for (path, value) in &projection.values {
        field(path.as_bytes());
        field(match value.scalar_encoding {
            ScalarEncoding::Utf8 => b"text",
            ScalarEncoding::Json => b"json",
        });
        field(&value.bytes);
    }
    hash.finalize().into()
}

impl<R: RuleRuntime> ExchangeInventory<R> {
    pub fn select_stalled_read(
        &self,
        head: SourceEvent,
        context: MatchContext<'_, R>,
        clocks: impl Fn(&PreparedExchange<R>) -> R::Context,
        validate: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<()>,
    ) -> Result<Option<(SelectedExchange<R::Comparison>, EarlyReplyClaim)>> {
        if context.session.is_some() || context.lane.is_some() {
            return Ok(None);
        }
        let sequence = &self.lifecycle.sequence;
        let Some(window) = sequence
            .stalled_read_window(head)
            .filter(|window| !window.refilling)
        else {
            return Ok(None);
        };
        let forms = RequestForms::new(
            context.request,
            context.request_session,
            context.request_projection,
        )?;
        let candidates = self.request_candidates(&context, ScopePartition::Run, &forms)?;
        let mut reply_with_pending_predecessor = None;
        for index in candidates
            .after(usize::try_from(head.sequence)?)
            .take_while(|&index| index <= window.end)
            .take(MAX_LATER_REQUEST_CANDIDATES)
        {
            let candidate = &self.exchanges[index];
            let Some(prepared) = &candidate.request else {
                continue;
            };
            if !eligible(candidate)
                || !self
                    .lifecycle
                    .live_status(index, candidate.status)
                    .is_available()
                || !accepts_session(candidate.session_step.as_ref(), context.request_session)
                || !self.sessions.accepts(
                    context.protocol,
                    context.endpoint,
                    candidate.native.lane.as_deref(),
                    None,
                )
            {
                continue;
            }
            let predecessors_delivered = self.lane_deliveries_complete(index);
            if !predecessors_delivered
                && (candidate.session_step.is_some() || reply_with_pending_predecessor.is_some())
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
            if reply.head != head
                || !self.stalled_read_has_duplicate(candidate, head, window.end)?
            {
                continue;
            }
            let comparison = form.compare::<R>(prepared, clocks(candidate), context.metadata)?;
            if !R::passed(&comparison)
                || R::inferred_identity_count(&comparison) != 0
                || R::has_deferred_findings(prepared, &comparison)
                || validate(candidate, &comparison).is_err()
            {
                continue;
            }
            let selected = (
                SelectedExchange {
                    index,
                    comparison,
                    new_mappings: 0,
                    exact_form: ExactRequestForm::None,
                },
                EarlyReplyClaim { index, reply },
            );
            if predecessors_delivered {
                return Ok(Some(selected));
            }
            // Prefer a reply whose Source predecessors have already delivered.
            // A stalled duplicate can also use a later standalone exchange.
            reply_with_pending_predecessor = Some(selected);
        }
        Ok(reply_with_pending_predecessor)
    }

    pub fn reserve_stalled_read_reply(
        &self,
        index: usize,
        claim: &crate::SequenceClaim,
        remaining_parts: Option<usize>,
        delivery_ready: impl FnOnce() -> bool,
    ) -> Result<bool> {
        let order = remaining_parts.map_or(ReplyOrder::StalledRead, |parts| {
            ReplyOrder::StalledReadTail { parts }
        });
        let Some(reply) = claim.plan_admitted_early_reply(order) else {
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
            || !self.stalled_read_has_duplicate(candidate, head, window.end)?
            || !delivery_ready()
            || !claim.reserve_admitted_early_reply(reply)?
        {
            return Ok(false);
        }
        tracing::info!(
            blocked_seq = head.sequence,
            reply_to_seq = index,
            protocol = candidate.protocol.as_str(),
            remaining_parts,
            "released the reply for a duplicate request while the Source was stalled"
        );
        Ok(true)
    }

    fn stalled_read_has_duplicate(
        &self,
        candidate: &PreparedExchange<R>,
        head: SourceEvent,
        through: usize,
    ) -> Result<bool> {
        let Some(prepared) = candidate.request.as_ref() else {
            return Ok(false);
        };
        let (Some(capture), Some(projection)) =
            (candidate.source.capture.as_ref(), R::projection(prepared))
        else {
            return Ok(false);
        };
        if self
            .completed_requests
            .contains(candidate, capture, projection)
        {
            return Ok(true);
        }
        let key = CandidateKey {
            scope: ScopePartition::Run,
            protocol: candidate.protocol,
            endpoint: candidate.native.endpoint.clone(),
            structure: serde_json::to_vec(R::indexed_structure(prepared))?,
        };
        let from = candidate
            .index
            .min(usize::try_from(head.sequence)?)
            .saturating_sub(1);
        let postings = self.candidates.lookup(&key);
        Ok(postings
            .after(from)
            .take_while(|&index| index <= through)
            .take(MAX_LATER_REQUEST_CANDIDATES)
            .any(|index| {
                let other = &self.exchanges[index];
                index != candidate.index
                    && eligible(other)
                    && other.source.capture.as_ref().is_some_and(|other_capture| {
                        other_capture.process_epoch == capture.process_epoch
                            && other_capture.phase == capture.phase
                            && nearby_requests(
                                other_capture.started_at.timestamp_micros(),
                                capture.started_at.timestamp_micros(),
                            )
                    })
                    && other
                        .request
                        .as_ref()
                        .and_then(R::projection)
                        .is_some_and(|request| projection.exactly_matches(request))
            }))
    }
}

pub(super) fn eligible<R: RuleRuntime>(exchange: &PreparedExchange<R>) -> bool {
    exchange.source.source.is_run_owned()
        && exchange.native.request().is_some()
        && exchange
            .source
            .capture
            .as_ref()
            .is_some_and(|capture| capture.semantic_required)
        && match exchange.session_step {
            None => true,
            Some(ReplaySessionStep::ImplicitStart) => exchange.is_concurrent_read(),
            _ => false,
        }
}

fn nearby_requests(a: i64, b: i64) -> bool {
    a.abs_diff(b) <= MAX_SOURCE_GAP_MICROS
}
