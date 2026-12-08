use super::*;
pub use traffic_engine_replay::replay::native::*;
mod connection;
pub(super) mod request;
pub(crate) use connection::handle_connection;

use traffic_protocol::{ProtocolId, connection::Endpoint};

pub(super) fn source_subscription_connection(
    anchor: &traffic_model::recording::ProtocolRef,
) -> Option<uuid::Uuid> {
    uuid::Uuid::try_parse(anchor.fields().get("connection_id")?.as_str()?).ok()
}

fn shared_subscription_connection(
    anchors: &[traffic_model::recording::ProtocolRef],
) -> Option<uuid::Uuid> {
    let (first, rest) = anchors.split_first()?;
    let connection = source_subscription_connection(first)?;
    rest.iter()
        .all(|anchor| source_subscription_connection(anchor) == Some(connection))
        .then_some(connection)
}
