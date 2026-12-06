//! Keep a bounded last completed request on each physical Source connection.
//! Only a successful Target wire delivery can create this evidence.
use std::{collections::HashMap, sync::Arc};

use anyhow::Result;
use traffic_model::recording::CapturePhase;
use traffic_protocol::{
    ProtocolId,
    connection::{Endpoint, RecordedInput},
    message::{MessageEncoder, ProjectedMessage, ProtocolMessage},
};
use uuid::Uuid;

use super::{PreparedExchange, RuleRuntime};

const MAX_LANES: usize = 256;
const MAX_LANE_NAME_BYTES: usize = 1024;
const REQUEST_BYTES: usize = 16 * 1024;
const RESULT_BYTES: usize = 64 * 1024;

type LaneGroup = HashMap<Endpoint, HashMap<String, LastRequest>>;

#[derive(Default)]
pub(super) struct ReadWitnesses {
    groups: HashMap<(Uuid, ProtocolId), LaneGroup>,
    count: usize,
    evicted: bool,
}

struct LastRequest {
    index: usize,
    phase: CapturePhase,
    started_micros: i64,
    request: Option<Arc<dyn ProtocolMessage>>,
    response: Option<Arc<dyn MessageEncoder>>,
}

impl ReadWitnesses {
    pub(super) fn remember<R: RuleRuntime>(&mut self, exchange: &PreparedExchange<R>) {
        let (Some(lane), Some(capture), RecordedInput::Request(request)) = (
            &exchange.native.lane,
            &exchange.source.capture,
            &exchange.native.input,
        ) else {
            return;
        };
        if !exchange.source.source.is_run_owned()
            || !capture.semantic_required
            || lane.len() > MAX_LANE_NAME_BYTES
            || exchange.native.endpoint.host.len() > MAX_LANE_NAME_BYTES
        {
            return;
        }
        let group = (capture.process_epoch, exchange.protocol);
        let new = || {
            let request = request
                .replay_read_witness_bytes()
                .filter(|&size| size <= REQUEST_BYTES)
                .map(|_| request.clone());
            let response = request.as_ref().and_then(|_| {
                let response = &exchange.native.response;
                (response.stored().is_some()
                    || response
                        .replay_read_witness_bytes()
                        .is_some_and(|bytes| bytes <= RESULT_BYTES))
                .then(|| response.clone())
            });
            LastRequest {
                index: exchange.index,
                phase: capture.phase,
                started_micros: capture.started_at.timestamp_micros(),
                request,
                response,
            }
        };
        if let Some(prior) = self
            .groups
            .get_mut(&group)
            .and_then(|endpoints| endpoints.get_mut(&exchange.native.endpoint))
            .and_then(|lanes| lanes.get_mut(lane))
        {
            if prior.index < exchange.index {
                *prior = new();
            }
            return;
        }
        if self.count == MAX_LANES {
            // An absent lane can no longer be proven fresh. Repopulate only
            // from subsequent receipts, keeping the history bound absolute.
            self.groups.clear();
            self.count = 0;
            self.evicted = true;
        }
        self.groups
            .entry(group)
            .or_default()
            .entry(exchange.native.endpoint.clone())
            .or_default()
            .insert(lane.clone(), new());
        self.count += 1;
    }

    pub(super) fn compatible<R: RuleRuntime>(
        &self,
        head: &PreparedExchange<R>,
        candidate: &PreparedExchange<R>,
    ) -> Result<bool> {
        let (Some(lane), Some(candidate_lane), Some(capture), Some(other)) = (
            &head.native.lane,
            &candidate.native.lane,
            &head.source.capture,
            &candidate.source.capture,
        ) else {
            return Ok(false);
        };
        if lane == candidate_lane
            || lane.len() > MAX_LANE_NAME_BYTES
            || candidate_lane.len() > MAX_LANE_NAME_BYTES
            || head.native.endpoint.host.len() > MAX_LANE_NAME_BYTES
            || head.protocol != candidate.protocol
            || head.native.endpoint != candidate.native.endpoint
            || capture.process_epoch != other.process_epoch
            || capture.phase != other.phase
            || !capture.semantic_required
            || !other.semantic_required
            || !head.source.source.is_run_owned()
            || !candidate.source.source.is_run_owned()
        {
            return Ok(false);
        }
        let prior = self
            .groups
            .get(&(capture.process_epoch, head.protocol))
            .and_then(|group| group.get(&head.native.endpoint))
            .and_then(|lanes| lanes.get(lane));
        let same_prefix = match prior {
            Some(prior) => {
                if prior.index >= head.index || prior.phase != capture.phase {
                    return Ok(false);
                }
                let (Some(request), Some(projection)) = (
                    &prior.request,
                    candidate.request.as_ref().and_then(R::projection),
                ) else {
                    return Ok(false);
                };
                request.project()?.exactly_matches(projection)
            }
            None if self.evicted => return Ok(false),
            None => false,
        };
        let Some(result) = read_result(&candidate.native.response)? else {
            return Ok(false);
        };
        if !same_prefix {
            return Ok(result.replay_is_concurrent_read_result());
        }
        let Some(previous) = prior.and_then(|read| read.response.as_ref()) else {
            return Ok(false);
        };
        Ok(read_result(previous)?
            .is_some_and(|previous| previous.replay_equivalent_read_result(result.as_ref())))
    }

    /// A completed request can establish equivalence for another Source slot.
    /// It cannot provide that slot's admission or delivery receipt.
    pub(super) fn stalled_equivalent<R: RuleRuntime>(
        &self,
        candidate: &PreparedExchange<R>,
        projection: &ProjectedMessage,
        result: &dyn MessageEncoder,
    ) -> Result<Option<bool>> {
        let (Some(lane), Some(capture)) = (&candidate.native.lane, &candidate.source.capture)
        else {
            return Ok(None);
        };
        let Some(lanes) = self
            .groups
            .get(&(capture.process_epoch, candidate.protocol))
            .and_then(|endpoints| endpoints.get(&candidate.native.endpoint))
        else {
            return Ok(None);
        };
        let mut equivalent = None;
        for (prior_lane, prior) in lanes {
            if prior_lane == lane
                || prior.index >= candidate.index
                || prior.phase != capture.phase
                || !super::stalled_read::nearby_reads(
                    prior.started_micros,
                    capture.started_at.timestamp_micros(),
                )
            {
                continue;
            }
            if let Some(request) = &prior.request
                && request.project()?.exactly_matches(projection)
            {
                let Some(response) = &prior.response else {
                    return Ok(Some(false));
                };
                if !read_result(response)?.is_some_and(|prior| {
                    result.replay_equivalent_stalled_read_result(prior.as_ref())
                }) {
                    return Ok(Some(false));
                }
                equivalent = Some(true);
            }
        }
        Ok(equivalent)
    }
}

pub(super) fn read_result(
    response: &Arc<dyn MessageEncoder>,
) -> Result<Option<Arc<dyn MessageEncoder>>> {
    if let Some(stored) = response.stored() {
        stored.load_read_witness(RESULT_BYTES)
    } else {
        Ok(response
            .replay_read_witness_bytes()
            .is_some_and(|bytes| bytes <= RESULT_BYTES)
            .then(|| response.clone()))
    }
}

pub(super) fn equivalent_results(
    first: &Arc<dyn MessageEncoder>,
    other: &Arc<dyn MessageEncoder>,
) -> Result<bool> {
    let Some(first) = read_result(first)? else {
        return Ok(false);
    };
    Ok(
        read_result(other)?
            .is_some_and(|other| first.replay_equivalent_read_result(other.as_ref())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange::{ExchangeInventory, SourceContext};
    use bytes::Bytes;
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use traffic_model::recording::{CaptureMetadata, ProtocolRef};
    use traffic_protocol::{connection::RecordedExchange, message::ProjectedMessage};

    struct Small(&'static str);
    impl ProtocolMessage for Small {
        fn replay_read_witness_bytes(&self) -> Option<usize> {
            (self.0 != "oversize").then_some(16)
        }
        fn as_any(&self) -> Option<&dyn std::any::Any> {
            Some(self)
        }
        fn project(&self) -> Result<ProjectedMessage> {
            Ok(ProjectedMessage {
                structure: json!(self.0),
                values: BTreeMap::new(),
            })
        }
        fn locate(&self, _: &Value) -> Result<Vec<String>> {
            Ok(Vec::new())
        }
        fn evidence(&self, _: &Value) -> Result<Value> {
            Ok(Value::Null)
        }
    }
    impl MessageEncoder for Small {
        fn replay_is_concurrent_read_result(&self) -> bool {
            self.0 != "error"
        }
        fn replay_equivalent_read_result(&self, other: &dyn MessageEncoder) -> bool {
            other
                .as_any()
                .and_then(|other| other.downcast_ref::<Small>())
                .is_some_and(|other| self.replay_is_concurrent_read_result() && self.0 == other.0)
        }
        fn encode(&self, _: &BTreeMap<String, Bytes>) -> Result<Bytes> {
            Ok(Bytes::new())
        }
    }

    fn add(
        inventory: &mut ExchangeInventory,
        lane: &str,
        request: &'static str,
        response: &'static str,
    ) -> Result<usize> {
        let index = inventory.exchanges.len();
        let id = Uuid::new_v4();
        let epoch = Uuid::from_u128(1);
        let protocol = ProtocolId::new("witness");
        let reference = ProtocolRef::exchange(protocol.as_str(), id);
        let capture: CaptureMetadata = serde_json::from_value(json!({
            "exchange_id": id, "sequence": index + 1, "process_epoch": epoch,
            "phase": "runtime", "started_at": "2020-01-01T00:00:00Z", "protocol_ref": reference,
            "attribution": {"kind":"process","process_epoch":epoch,"source_task":"test"},
            "effect_index":0, "semantic_required":true
        }))?;
        inventory.register(
            protocol,
            RecordedExchange {
                reference,
                endpoint: Endpoint {
                    host: "localhost".into(),
                    port: 17,
                },
                lane: Some(lane.to_owned()),
                response_delay: Default::default(),
                input: RecordedInput::Request(Arc::new(Small(request))),
                response: Arc::new(Small(response)),
            },
            SourceContext {
                source: crate::ReplaySource::Process,
                case_id: None,
                position: index as u64,
                capture: Some(capture),
            },
            Default::default(),
        )
    }

    #[test]
    fn identical_delivered_prefix_requires_its_complete_result() -> Result<()> {
        let mut inventory = ExchangeInventory::default();
        let prefix = add(&mut inventory, "a", "read", "first")?;
        let head = add(&mut inventory, "a", "next", "other")?;
        let equal = add(&mut inventory, "b", "read", "first")?;
        let unequal = add(&mut inventory, "b", "read", "second")?;
        let distinct = add(&mut inventory, "b", "distinct", "second")?;
        let error = add(&mut inventory, "b", "distinct", "error")?;
        let mut history = ReadWitnesses::default();
        let entries = &inventory.exchanges;
        assert!(history.compatible(&entries[head], &entries[unequal])?);
        history.remember(&entries[prefix]);
        assert!(history.compatible(&entries[head], &entries[equal])?);
        assert!(!history.compatible(&entries[head], &entries[unequal])?);
        assert!(history.compatible(&entries[head], &entries[distinct])?);
        assert!(!history.compatible(&entries[head], &entries[error])?);
        assert!(!history.compatible(&entries[head], &entries[head])?);
        Ok(())
    }

    #[test]
    fn evicted_or_oversize_prefix_remains_unknown_until_another_receipt() -> Result<()> {
        let mut inventory = ExchangeInventory::default();
        let mut history = ReadWitnesses::default();
        for lane in 0..=MAX_LANES {
            let prefix = add(&mut inventory, &lane.to_string(), "read", "first")?;
            history.remember(&inventory.exchanges[prefix]);
        }
        let prefix = add(&mut inventory, "0", "oversize", "first")?;
        let next = add(&mut inventory, "0", "read", "first")?;
        let head = add(&mut inventory, "0", "next", "result")?;
        let candidate = add(&mut inventory, "b", "read", "first")?;
        let entries = &inventory.exchanges;
        assert!(!history.compatible(&entries[head], &entries[candidate])?);
        history.remember(&entries[prefix]);
        assert!(!history.compatible(&entries[head], &entries[candidate])?);
        history.remember(&entries[next]);
        // An older physical write receipt cannot replace the last Source slot.
        history.remember(&entries[prefix]);
        assert!(history.compatible(&entries[head], &entries[candidate])?);
        Ok(())
    }
}
