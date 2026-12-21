//! Freeze request evidence at first failure, before abort drops the waiters.
use super::*;
use serde::Serialize;
use traffic_engine_replay::replay::native::{Inventory, request::Request};
use traffic_model::observation::RequestObservation;
use traffic_replay::SourceEvent;

const LIMIT: usize = 8;

#[derive(Clone, Debug, Serialize)]
pub(in crate::replay) struct RequestContext {
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<RequestInfo>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    generated_inputs: Vec<super::super::generated::SiteEvidence>,
    total: usize,
    same_endpoint: usize,
    arrivals: Vec<ArrivalInfo>,
}

#[derive(Clone, Debug, Serialize)]
struct RequestInfo {
    protocol: ProtocolId,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation: Option<String>,
    metadata: Option<RequestObservation>,
}

impl RequestInfo {
    fn new(protocol: ProtocolId, message: &dyn ProtocolMessage) -> Self {
        let operation = message
            .command_name()
            .unwrap_or_else(|| message.position_operation());
        // Never put the URL, SQL, keys, arguments or request body into status.
        let safe = (1..=32).contains(&operation.len())
            && operation
                .bytes()
                .all(|b| b.is_ascii_alphabetic() || b == b'_');
        Self {
            protocol,
            operation: safe.then(|| operation.to_owned()),
            metadata: message.request_observation().copied(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct ArrivalInfo {
    #[serde(flatten)]
    request: RequestInfo,
    stage: Stage,
    same_endpoint: Option<bool>,
    owner: Owner,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_observation_id: Option<Uuid>,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum Stage {
    Rejected,
    Waiting,
    Arriving,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum Owner {
    Unknown,
    MissingMetadata,
    TransactionControl,
    DifferentScope,
    TaskBindingMismatch,
    Compatible,
}

// Evidence only. Never use this ordering to admit a dependency.
fn evidence_rank(
    witness: bool,
    stage: Stage,
    same_endpoint: bool,
    owner: Owner,
) -> (bool, bool, bool, u8) {
    let priority = match owner {
        Owner::Compatible => 0,
        Owner::MissingMetadata | Owner::TaskBindingMismatch => 1,
        Owner::TransactionControl | Owner::Unknown => 2,
        Owner::DifferentScope => 3,
    };
    (
        !witness,
        !matches!(stage, Stage::Rejected),
        !same_endpoint,
        priority,
    )
}

fn owner(
    native: &Inventory,
    source: Option<&dyn ProtocolMessage>,
    target: &dyn ProtocolMessage,
) -> Owner {
    let Some(source) = source else {
        return Owner::Unknown;
    };
    let Some(expected) = source.request_observation() else {
        return Owner::Unknown;
    };
    let Some(actual) = target.request_observation() else {
        return if target.ends_native_transaction() {
            Owner::TransactionControl
        } else {
            Owner::MissingMetadata
        };
    };
    if actual.scope != expected.scope {
        Owner::DifferentScope
    } else if !native.core.same_observation_owner(target, source) {
        Owner::TaskBindingMismatch
    } else {
        Owner::Compatible
    }
}

impl RequestContext {
    pub(in crate::replay::session) fn attach_inputs(
        &mut self,
        inputs: &super::super::generated::Inputs,
    ) {
        if let Some(meta) = self.source.as_ref().and_then(|info| info.metadata) {
            self.generated_inputs = inputs.evidence(meta);
        }
    }
}
impl PendingRequests {
    pub(in crate::replay) fn evidence(
        &self,
        native: &Inventory,
        expected: SourceEvent,
        witness: Option<Uuid>,
        rejected: Option<(&Request, Uuid, bool)>,
    ) -> RequestContext {
        let exchange = native.core.session_exchange(expected.dependency_sequence);
        let source = exchange.and_then(|e| e.native.request());
        let mut result = RequestContext {
            source: exchange
                .zip(source)
                .map(|(e, m)| RequestInfo::new(e.protocol, m)),
            generated_inputs: Vec::new(),
            total: 0,
            same_endpoint: 0,
            arrivals: Vec::new(),
        };
        let queue = self.queue.lock().expect("pending requests");
        let mut samples = Vec::new();
        let mut observe = |id,
                           retained: bool,
                           protocol,
                           endpoint: &Endpoint,
                           message: &dyn ProtocolMessage,
                           stage| {
            let same = exchange.map(|e| e.protocol == protocol && e.native.endpoint == *endpoint);
            result.total += 1;
            result.same_endpoint += usize::from(same == Some(true));
            // Keep the primary witness and rejecting request even with many unrelated waiters.
            let ownership = owner(native, source, message);
            let rank = evidence_rank(Some(id) == witness, stage, same == Some(true), ownership);
            let index = samples.partition_point(|(priority, _)| *priority <= rank);
            if index < LIMIT {
                samples.insert(
                    index,
                    (
                        rank,
                        ArrivalInfo {
                            request: RequestInfo::new(protocol, message),
                            stage,
                            same_endpoint: same,
                            owner: ownership,
                            target_observation_id: retained.then_some(id),
                        },
                    ),
                );
                samples.truncate(LIMIT);
            }
        };
        if let Some((request, id, retained)) = rejected {
            observe(
                id,
                retained,
                request.protocol,
                &request.endpoint,
                request.message.as_ref(),
                Stage::Rejected,
            );
        }
        let entries = queue
            .entries
            .iter()
            .map(|((_, id), e)| (*id, e, Stage::Waiting))
            .chain(
                queue
                    .arrivals
                    .iter()
                    .map(|(id, a)| (*id, &a.entry, Stage::Arriving)),
            );
        for (id, entry, stage) in entries {
            if rejected.is_some_and(|(_, other, _)| other == id) {
                continue;
            }
            if let Some(candidate) = &entry.candidate {
                observe(
                    id,
                    entry.retained,
                    entry.protocol,
                    &entry.endpoint,
                    candidate.message.as_ref(),
                    stage,
                );
            }
        }
        result.arrivals = samples.into_iter().map(|(_, arrival)| arrival).collect();
        result
    }
}

#[test]
fn failure_evidence_keeps_witness_and_rejection_then_prefers_relevant_waiters() {
    use Owner::*;
    let ranks = [
        evidence_rank(true, Stage::Waiting, false, DifferentScope),
        evidence_rank(false, Stage::Rejected, false, DifferentScope),
        evidence_rank(false, Stage::Waiting, true, Compatible),
        evidence_rank(false, Stage::Waiting, true, MissingMetadata),
        evidence_rank(false, Stage::Waiting, true, DifferentScope),
        evidence_rank(false, Stage::Waiting, false, Compatible),
    ];
    assert!(ranks.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(
        ranks[3],
        evidence_rank(false, Stage::Waiting, true, TaskBindingMismatch)
    );
}
