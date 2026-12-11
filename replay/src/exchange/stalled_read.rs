//! Release an exact duplicate dependency request when the Source frontier stalls.
use super::request_order::MAX_LATER_REQUEST_CANDIDATES;
use super::*;
use crate::{
    EventKind, SourceEvent,
    early_reply::{MAX_EVENTS, MAX_SOURCE_GAP_MICROS, ReplyOrder},
};
use ring::digest::{Context, SHA256};
use std::collections::VecDeque;
use traffic_model::recording::CapturePhase;
use traffic_protocol::message::ScalarEncoding;

#[derive(Default)]
pub(super) struct CompletedRequests {
    entries: VecDeque<CompletedRequest>,
}

struct CompletedRequest {
    fingerprint: [u8; 32],
    observation_scope: Option<RequestScope>,
    task: Option<Uuid>,
    protocol: ProtocolId,
    endpoint: Endpoint,
    index: usize,
    process_epoch: Uuid,
    phase: CapturePhase,
    started_micros: i64,
}

impl CompletedRequests {
    pub(super) fn remember<R: RuleRuntime>(
        &mut self,
        exchange: &PreparedExchange<R>,
        task: Option<Uuid>,
    ) {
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
            fingerprint: exchange
                .request_fingerprint
                .unwrap_or_else(|| request_fingerprint(projection, None)),
            observation_scope: exchange.native.observation_scope(),
            task,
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
        task: Option<Uuid>,
    ) -> bool {
        let fingerprint = candidate
            .request_fingerprint
            .unwrap_or_else(|| request_fingerprint(projection, None));
        let scope = candidate.native.observation_scope();
        self.entries.iter().rev().any(|prior| {
            prior.index != candidate.index
                && prior.fingerprint == fingerprint
                && prior.observation_scope == scope
                && prior.task == task
                && prior.protocol == candidate.protocol
                && prior.endpoint == candidate.native.endpoint
                && prior.process_epoch == capture.process_epoch
                && prior.phase == capture.phase
                && nearby_requests(prior.started_micros, capture.started_at.timestamp_micros())
        })
    }
}

pub(super) fn request_fingerprint(
    projection: &ProjectedMessage,
    serialized_structure: Option<&[u8]>,
) -> [u8; 32] {
    let mut hash = Context::new(&SHA256);
    let mut field = |bytes: &[u8]| {
        hash.update(&bytes.len().to_le_bytes());
        hash.update(bytes);
    };
    match serialized_structure {
        Some(bytes) => field(bytes),
        None => field(projection.structure.to_string().as_bytes()),
    }
    for (path, value) in &projection.values {
        field(path.as_bytes());
        field(match value.scalar_encoding {
            ScalarEncoding::Utf8 => b"text",
            ScalarEncoding::Json => b"json",
        });
        field(&value.bytes);
    }
    hash.finish().as_ref().try_into().expect("SHA-256 digest")
}

impl<R: RuleRuntime> ExchangeInventory<R> {
    pub fn select_stalled_read(
        &self,
        head: SourceEvent,
        context: MatchContext<'_, R>,
        clocks: impl Fn(&PreparedExchange<R>) -> R::Context,
        validate: impl Fn(&PreparedExchange<R>, &R::Comparison) -> Result<()>,
    ) -> Result<Option<(SelectedExchange<R::Comparison>, EarlyReplyClaim)>> {
        if !(head.kind == EventKind::Request || head.kind.is_primary_response())
            || context.session.is_some()
            || context.lane.is_some()
        {
            return Ok(None);
        }
        let sequence = &self.lifecycle.sequence;
        let Some(window) = sequence
            .stalled_read_window(head)
            .filter(|window| !window.requests.refilling)
        else {
            return Ok(None);
        };
        let forms = RequestForms::new(
            context.request,
            context.request_session,
            context.request_projection,
            &self.tasks,
        )?;
        let candidates = self.request_candidates(&context, ScopePartition::Run, &forms)?;
        for index in candidates
            .after(usize::try_from(head.sequence)?)
            .take_while(|&index| index <= window.requests.end)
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
                || (candidate.session_step.is_some() && !self.lane_deliveries_complete(index))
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
            let Some(reply) = sequence.plan_stalled_read_reply(u64::try_from(index)?, &window)
            else {
                continue;
            };
            if reply.head != head
                || !self.stalled_read_has_duplicate(candidate, head, window.requests.end)?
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
            // This is already the stalled fallback. Claim the first eligible
            // Source copy so a later ready connection cannot consume its peer.
            return Ok(Some((
                SelectedExchange {
                    index,
                    comparison,
                    new_mappings: 0,
                    exact_form: ExactRequestForm::None,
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
            .filter(|window| !window.requests.refilling)
        else {
            return Ok(false);
        };
        let candidate = &self.exchanges[index];
        if !eligible(candidate)
            || !self.lane_deliveries_complete(index)
            || !self.stalled_read_has_duplicate(candidate, head, window.requests.end)?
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
        let task = self.tasks.source_task(
            candidate
                .native
                .request()
                .and_then(ProtocolMessage::request_observation),
        );
        if self
            .completed_requests
            .contains(candidate, capture, projection, task)
        {
            return Ok(true);
        }
        let key = CandidateKey {
            scope: ScopePartition::Run,
            observation_scope: candidate.native.observation_scope(),
            task,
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

#[cfg(test)]
mod tests {
    use super::*;
    use traffic_protocol::message::ProjectedValue;

    #[test]
    fn prepared_fingerprint_matches_the_delivery_fallback() -> Result<()> {
        let projection = ProjectedMessage {
            structure: serde_json::json!({"query": ["users", "\t\u{00e9}", 1e-12]}),
            values: [
                ("/name".to_owned(), ProjectedValue::bytes("example")),
                ("/value".to_owned(), ProjectedValue::json(b"42".as_slice())),
            ]
            .into_iter()
            .collect(),
        };
        let structure = serde_json::to_vec(&projection.structure)?;
        assert_eq!(
            request_fingerprint(&projection, Some(&structure)),
            request_fingerprint(&projection, None),
        );
        Ok(())
    }
}
