//! Finite Redis reads use the latest successfully delivered write to their slot.
use super::*;
use std::collections::HashMap;
use traffic_policy_value::{PreparedMessage, StoredValue};
use traffic_protocol::message::ProtocolMessage;
use traffic_protocol_redis::{
    message::RequestMessage,
    storage_replay::{
        ReadLink, ReadQuery, ScopeHistory, SourceArgument, Stamp, WriteEffect, delivered,
        delivered_writes, request, source_facts,
    },
};
use traffic_replay::WaitRegistration;

#[derive(Default)]
pub(super) struct Storage {
    cases: HashMap<String, CaseStorage>,
    run: ScopeHistory,
    session_reads: HashMap<usize, Stamp>,
    delivered: delivered::State,
}

#[derive(Default)]
struct CaseStorage {
    history: ScopeHistory,
    reads: HashMap<usize, Stamp>,
    has_value_policy: bool,
}

impl std::fmt::Debug for Storage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisStorage")
            .field("prepared_cases", &self.cases.len())
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
pub struct StorageDelivery {
    writes: Vec<WriteEffect>,
    reads: Vec<ReadLink>,
}

impl StorageDelivery {
    pub(super) fn is_empty(&self) -> bool {
        self.writes.is_empty() && self.reads.is_empty()
    }
}

type Exchange = traffic_replay::exchange::PreparedExchange<crate::value_extensions::ValueRules>;

fn messages(exchange: &Exchange) -> Option<(&RequestMessage, &PreparedMessage)> {
    if exchange.protocol.as_str() != "redis" {
        return None;
    }
    Some((
        request(exchange.native.request()?)?,
        exchange.response.as_ref()?,
    ))
}

impl Storage {
    fn case(&mut self, case: &str) -> &mut CaseStorage {
        self.cases.entry(case.to_owned()).or_default()
    }

    pub(super) fn observe_value_policy(&mut self, exchange: &Exchange) {
        if exchange.protocol.as_str() == "redis"
            && exchange.source.source == ReplaySource::Case
            && let Some(case) = exchange.source.case_id.as_deref()
            && self
                .cases
                .get(case)
                .is_none_or(|storage| !storage.has_value_policy)
            && exchange
                .request
                .iter()
                .chain(exchange.response.iter())
                .any(|message| message.has_bound_values())
        {
            self.case(case).has_value_policy = true;
        }
    }

    pub(super) fn register(&mut self, exchange: &Exchange, event: &Value, event_session: bool) {
        let Some((request, response)) = messages(exchange) else {
            return;
        };
        self.observe_value_policy(exchange);
        let response = response.projection();
        let case = exchange
            .source
            .case_id
            .as_deref()
            .filter(|_| exchange.source.source == ReplaySource::Case);
        let facts = source_facts(request, response);
        let has_read_slots = (event_session || case.is_some()) && facts.read_has_values;
        if facts.effects.is_empty() && !has_read_slots {
            return;
        }
        let stamp = Stamp::from_record(exchange.index, &exchange.native.reference, event);
        let scope = match case {
            Some(case) => {
                let storage = self.case(case);
                if has_read_slots {
                    storage.reads.insert(exchange.index, stamp);
                }
                &mut storage.history
            }
            None => {
                if has_read_slots {
                    self.session_reads.insert(exchange.index, stamp);
                }
                &mut self.run
            }
        };
        for change in facts.effects {
            scope.record(
                &exchange.native.endpoint,
                change.location,
                stamp,
                if event_session || case.is_some() {
                    change.argument
                } else {
                    None
                },
            );
        }
    }
}

#[cfg(test)]
mod tests;

impl Inventory {
    pub fn prepare_storage_delivery(
        &self,
        index: usize,
        actual: &dyn ProtocolMessage,
    ) -> StorageDelivery {
        if !self.prepare_redis_storage {
            return StorageDelivery::default();
        }
        let exchange = &self.core.exchanges[index];
        let Some((source, response)) = messages(exchange) else {
            return StorageDelivery::default();
        };
        let case = exchange
            .source
            .case_id
            .as_deref()
            .and_then(|case| self.redis_storage.cases.get(case));
        if exchange.source.source == ReplaySource::Case
            && case.is_none_or(|storage| !storage.has_value_policy)
        {
            return StorageDelivery::default();
        }
        let Some(actual) = request(actual) else {
            return StorageDelivery::default();
        };
        let is_case = exchange.source.source == ReplaySource::Case;
        let run = &self.redis_storage.run;
        let read = if let Some(case) = case {
            case.reads
                .get(&index)
                .map(|stamp| (&case.history, Some(run), *stamp))
        } else {
            self.redis_storage
                .session_reads
                .get(&index)
                .map(|stamp| (run, None, *stamp))
        };
        let projection = response.projection();
        if let Some((history, inherited, stamp)) = read {
            let reads = history.read_links(
                inherited,
                ReadQuery {
                    endpoint: &exchange.native.endpoint,
                    stamp,
                    source,
                    target: actual,
                    response: projection,
                },
                |index, argument, target| {
                    if let Some(writer) = self.core.exchanges.get(index) {
                        return SourceArgument::from_request(
                            request(writer.native.request()?)?,
                            argument,
                        );
                    }
                    let receipt = self.redis_storage.delivered.current_write(
                        &exchange.native.endpoint,
                        target,
                        index,
                        argument,
                    )?;
                    Some(receipt.value.as_ref()?.source_argument())
                },
            );
            StorageDelivery {
                reads,
                writes: Vec::new(),
            }
        } else {
            StorageDelivery {
                writes: delivered_writes(source, actual, projection, self.event_session || is_case),
                reads: Vec::new(),
            }
        }
    }

    pub fn wait_for_storage_delivery(
        &self,
        delivery: &StorageDelivery,
    ) -> Result<Option<WaitRegistration>> {
        for link in &delivery.reads {
            let Some(exchange) = self.core.exchanges.get(link.writer) else {
                // Streaming only evicts consumed exchanges. Rendering still
                // requires this writer to own the live Target value.
                continue;
            };
            let lifecycle = &self.core.lifecycle;
            if lifecycle
                .live_status(link.writer, exchange.status)
                .is_consumed()
            {
                continue;
            }
            if let Some(wait) = lifecycle.wait_for(link.writer, admission::Barrier::Delivered) {
                return Ok(Some(wait));
            }
            anyhow::bail!("Redis read requires a successfully delivered preceding write");
        }
        Ok(None)
    }

    pub fn publish_storage_delivery(
        &mut self,
        index: usize,
        delivery: &StorageDelivery,
        completed_at: tokio::time::Instant,
    ) {
        if self.event_session {
            self.redis_storage.session_reads.remove(&index);
        }
        if delivery.writes.is_empty() {
            return;
        }
        let exchange = &self.core.exchanges[index];
        for write in &delivery.writes {
            self.redis_storage.delivered.publish(
                &exchange.native.endpoint,
                exchange.source.source == ReplaySource::Case,
                &write.location,
                delivered::Receipt {
                    completed_at,
                    index,
                    argument: write.argument,
                    value: write.value.clone(),
                },
            );
        }
    }

    pub fn finish_storage_preparation(&mut self, case: &str) {
        let Some(storage) = self.redis_storage.cases.get_mut(case) else {
            return;
        };
        if storage.has_value_policy {
            storage.history.prepare();
            self.redis_storage.run.prepare();
        } else {
            self.redis_storage.cases.remove(case);
        }
    }

    pub fn clear_storage_deliveries(&mut self, case: &str) {
        self.redis_storage.delivered.clear_case();
        self.redis_storage.cases.remove(case);
    }

    pub(super) fn storage_values(
        &self,
        index: usize,
        delivery: &StorageDelivery,
        response: &PreparedMessage,
    ) -> Result<BTreeMap<String, StoredValue>> {
        let endpoint = &self.core.exchanges[index].native.endpoint;
        let mut values = BTreeMap::new();
        for link in &delivery.reads {
            let latest = self
                .redis_storage
                .delivered
                .current_write(endpoint, &link.target, link.writer, link.argument)
                .context(
                    "Redis read no longer refers to the current Target write at this key and field",
                )?;
            let bytes = match &latest.value {
                Some(value) => &value.target,
                None if response.has_value_rules(&link.path) => {
                    &response.projection().values[&link.path].bytes
                }
                None => continue,
            };
            values.insert(
                link.path.clone(),
                StoredValue::from_write(link.writer, bytes.clone()),
            );
        }
        Ok(values)
    }
}
