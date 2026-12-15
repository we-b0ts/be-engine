//! Bridge protocol-owned write/read evidence to ordered native delivery.
use super::*;
use traffic_policy_value::{PreparedMessage, StoredValue};
use traffic_protocol::message::{MessageEncoder, ProtocolMessage};
use traffic_protocol_mysql::{message::RequestMessage, native::readback};

fn mysql_request(message: &dyn ProtocolMessage) -> Option<&RequestMessage> {
    message.as_any()?.downcast_ref()
}

#[derive(Default)]
pub enum StorageDelivery {
    #[default]
    None,
    Redis(redis_storage::RedisDelivery),
    Mysql(readback::Statement),
}

#[derive(Default)]
pub struct StorageReceipt(Option<readback::Receipt>);

impl StorageDelivery {
    pub(super) fn is_empty(&self) -> bool {
        match self {
            Self::None => true,
            Self::Redis(values) => values.is_empty(),
            // A prefetched Source packet predates the live transaction state.
            Self::Mysql(_) => false,
        }
    }
    pub(super) fn receipt(&self, encoder: &dyn MessageEncoder) -> StorageReceipt {
        StorageReceipt(if matches!(self, Self::Mysql(_)) {
            readback::receipt(encoder)
        } else {
            None
        })
    }
}

impl Inventory {
    /// Generated inputs already agree at the point of use. A write's Target
    /// spelling must never replace the immutable bytes of a subsequent read.
    pub(super) fn can_forward_recorded(&self, index: usize) -> bool {
        let exchange = &self.core.exchanges[index];
        let protocol = exchange.protocol.as_str();
        self.event_session
            && exchange.delivery.is_empty()
            && self.contracts.can_skip_response_rules(protocol)
            && self
                .providers
                .bindings()
                .for_protocol(protocol)
                .response
                .is_empty()
    }

    pub fn prepare_storage_delivery(
        &self,
        index: usize,
        actual: &dyn ProtocolMessage,
    ) -> StorageDelivery {
        let exchange = &self.core.exchanges[index];
        match exchange.protocol.as_str() {
            "mysql" if self.event_session && !self.can_forward_recorded(index) => {
                if let Some(source) = exchange.native.request().and_then(mysql_request) {
                    return StorageDelivery::Mysql(readback::prepare(
                        source,
                        actual,
                        index,
                        |table| {
                            self.contracts
                                .storage_row_key(exchange.protocol, table)
                                .map(|key| key.iter().map(|c| c.to_ascii_lowercase()).collect())
                        },
                    ));
                }
                StorageDelivery::None
            }
            "redis" => StorageDelivery::Redis(self.prepare_redis_delivery(index, actual)),
            _ => StorageDelivery::None,
        }
    }
    pub fn wait_for_storage_delivery(
        &self,
        storage: &StorageDelivery,
    ) -> Result<Option<traffic_replay::WaitRegistration>> {
        match storage {
            StorageDelivery::Redis(delivery) => self.wait_for_redis_delivery(delivery),
            _ => Ok(None),
        }
    }
    pub fn publish_storage_delivery(
        &mut self,
        index: usize,
        storage: StorageDelivery,
        receipt: StorageReceipt,
        completed_at: tokio::time::Instant,
    ) {
        match storage {
            StorageDelivery::Redis(delivery) => {
                self.publish_redis_delivery(index, &delivery, completed_at)
            }
            StorageDelivery::Mysql(statement) => {
                let native = &self.core.exchanges[index].native;
                if let (Some(lane), Some(receipt)) = (native.lane.as_deref(), receipt.0) {
                    if let Some(state) = self.mysql_storage.get_mut(&native.endpoint) {
                        state.finish(lane, statement, receipt);
                    } else if matches!(statement, readback::Statement::Change(_)) {
                        self.mysql_storage
                            .entry(native.endpoint.clone())
                            .or_default()
                            .finish(lane, statement, receipt);
                    }
                }
            }
            StorageDelivery::None => {}
        }
    }
    pub(super) fn mysql_readback(
        &self,
        index: usize,
        encoder: &dyn MessageEncoder,
    ) -> Vec<readback::ReadValue> {
        let native = &self.core.exchanges[index].native;
        native
            .lane
            .as_deref()
            .zip(self.mysql_storage.get(&native.endpoint))
            .zip(
                native
                    .request()
                    .and_then(mysql_request)
                    .and_then(|r| r.sql.as_deref()),
            )
            .map(|((lane, state), sql)| state.read(lane, sql, encoder))
            .unwrap_or_default()
    }

    pub(super) fn storage_values(
        &self,
        index: usize,
        storage: &StorageDelivery,
        response: &PreparedMessage,
        encoder: &dyn MessageEncoder,
    ) -> Result<BTreeMap<String, StoredValue>> {
        match storage {
            StorageDelivery::Redis(delivery) => {
                self.redis_storage_values(index, delivery, response)
            }
            StorageDelivery::Mysql(_) => {
                let values = self.mysql_readback(index, encoder);
                Ok(values
                    .into_iter()
                    .map(|v| (v.location, StoredValue::from_write(v.writer, v.bytes)))
                    .collect())
            }
            StorageDelivery::None => Ok(BTreeMap::new()),
        }
    }
}
