//! Freeze request evidence at first failure, before abort drops the waiters.
mod differences;
use super::*;
use differences::{ByteChanges, Comparison};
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
        Self::operation(protocol, operation, message.request_observation().copied())
    }

    fn operation(
        protocol: ProtocolId,
        operation: &str,
        metadata: Option<RequestObservation>,
    ) -> Self {
        // Never put the URL, SQL, keys, arguments or request body into status.
        let safe = (1..=32).contains(&operation.len())
            && operation
                .bytes()
                .all(|b| b.is_ascii_alphabetic() || b == b'_');
        Self {
            protocol,
            operation: safe.then(|| operation.to_owned()),
            metadata,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    rejection: Option<Rejection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    comparison: Option<Comparison>,
    #[serde(skip_serializing_if = "Option::is_none")]
    byte_changes: Option<ByteChanges>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Rejection {
    Command,
    SessionStep,
}

/// Witness IDs and the event that rejected a request can differ. Keep the
/// rejection and any decoded projections on their own observation.
pub(in crate::replay) struct Observed<'a> {
    id: Uuid,
    retained: bool,
    protocol: ProtocolId,
    endpoint: &'a Endpoint,
    input: Input<'a>,
    comparisons: Option<Arc<CandidateDiagnostics>>,
}

enum Input<'a> {
    Rejected {
        request: &'a Request,
        session_step_mismatch: bool,
    },
    Command(&'a str),
    Pending(&'a PendingCandidate, Stage),
}

impl<'a> Observed<'a> {
    pub(in crate::replay) fn rejected(
        id: Uuid,
        retained: bool,
        request: &'a Request,
        session_step_mismatch: bool,
    ) -> Self {
        Self {
            id,
            retained,
            protocol: request.protocol,
            endpoint: &request.endpoint,
            comparisons: request.diagnostics.clone(),
            input: Input::Rejected {
                request,
                session_step_mismatch,
            },
        }
    }

    pub(in crate::replay) fn command(
        id: Uuid,
        retained: bool,
        protocol: ProtocolId,
        endpoint: &'a Endpoint,
        command: &'a str,
    ) -> Self {
        Self {
            id,
            retained,
            protocol,
            endpoint,
            input: Input::Command(command),
            comparisons: None,
        }
    }

    fn pending(id: Uuid, entry: &'a Entry, stage: Stage) -> Option<Self> {
        Some(Self {
            id,
            retained: entry.retained,
            protocol: entry.protocol,
            endpoint: &entry.endpoint,
            input: Input::Pending(entry.candidate.as_ref()?, stage),
            comparisons: entry.comparisons.upgrade(),
        })
    }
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
        rejected: Option<Observed<'_>>,
    ) -> RequestContext {
        let exchange = native.core.session_exchange(expected.dependency_sequence);
        let source = exchange.and_then(|e| e.native.request());
        let codec = exchange.and_then(|e| native.providers.report_codec(e.protocol.as_str()));
        let schema = codec.as_ref().map(|codec| codec.diagnostics());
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
        let pending = queue
            .entries
            .iter()
            .filter_map(|((_, id), e)| Observed::pending(*id, e, Stage::Waiting))
            .chain(
                queue
                    .arrivals
                    .iter()
                    .filter_map(|(id, a)| Observed::pending(*id, &a.entry, Stage::Arriving)),
            );
        let rejected_id = rejected.as_ref().map(|row| row.id);
        let mut samples = Vec::new();
        for row in rejected
            .into_iter()
            .chain(pending.filter(|row| Some(row.id) != rejected_id))
        {
            let same_endpoint =
                exchange.map(|e| e.protocol == row.protocol && &e.native.endpoint == row.endpoint);
            result.total += 1;
            result.same_endpoint += usize::from(same_endpoint == Some(true));
            let (message, projection, stage) = match row.input {
                Input::Rejected { request, .. } => (
                    Some(request.message.as_ref()),
                    request.projection.as_ref(),
                    Stage::Rejected,
                ),
                Input::Pending(candidate, stage) => (
                    Some(candidate.message.as_ref()),
                    candidate.projection.as_ref(),
                    stage,
                ),
                Input::Command(_) => (None, None, Stage::Rejected),
            };
            let owner = message.map_or(Owner::Unknown, |m| owner(native, source, m));
            let rank = evidence_rank(
                Some(row.id) == witness,
                stage,
                same_endpoint == Some(true),
                owner,
            );
            let index = samples.partition_point(|(priority, _, _, _)| *priority <= rank);
            if index >= LIMIT {
                continue;
            }
            let mut rejection = None;
            let request = match row.input {
                Input::Rejected {
                    request,
                    session_step_mismatch,
                } => {
                    rejection = session_step_mismatch.then_some(Rejection::SessionStep);
                    RequestInfo::new(row.protocol, request.message.as_ref())
                }
                Input::Pending(candidate, _) => {
                    RequestInfo::new(row.protocol, candidate.message.as_ref())
                }
                Input::Command(command) => {
                    rejection = Some(Rejection::Command);
                    RequestInfo::operation(row.protocol, command, None)
                }
            };
            let info = ArrivalInfo {
                request,
                stage,
                same_endpoint,
                owner,
                target_observation_id: row.retained.then_some(row.id),
                rejection,
                comparison: None,
                byte_changes: None,
            };
            samples.insert(index, (rank, info, projection.cloned(), row.comparisons));
            samples.truncate(LIMIT);
        }
        drop(queue);
        let operation = result
            .source
            .as_ref()
            .and_then(|info| info.operation.as_ref());
        for (_, mut arrival, projection, diagnostics) in samples {
            arrival.comparison = diagnostics
                .as_ref()
                .zip(exchange)
                .and_then(|(diagnostics, exchange)| diagnostics.for_exchange(exchange))
                .map(|candidate| Comparison::new(candidate, schema));
            if arrival.same_endpoint == Some(true)
                && matches!(arrival.owner, Owner::Compatible | Owner::Unknown)
                && operation.is_some()
                && arrival.request.operation.as_ref() == operation
                && let Some(source) = exchange.and_then(|e| e.request.as_ref())
                && let (Some(schema), Some(projection)) = (schema, projection)
            {
                arrival.byte_changes =
                    ByteChanges::between(schema, source.projection(), &projection);
            }
            result.arrivals.push(arrival);
        }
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
