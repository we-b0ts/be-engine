//! Match Redis adapter callbacks to the admitted publisher in this Replay.
use std::collections::{BTreeMap, HashMap};

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use traffic_protocol::{
    connection::Endpoint,
    message::{MessageEncoder, ProtocolMessage},
};

use super::notification::NotificationMessage;
use crate::{message::RequestMessage, socketio_rpc as rpc};

#[derive(Debug, Default)]
pub struct RpcBindings {
    endpoints: HashMap<Endpoint, HashMap<Bytes, ChannelBindings>>,
}

#[derive(Debug, Default)]
struct ChannelBindings {
    targets: HashMap<rpc::Identity, rpc::Identity>,
    sources: HashMap<rpc::Identity, rpc::Identity>,
}

impl RpcBindings {
    /// Only admitted publications can establish a callback route.
    pub fn observe_publish(
        &mut self,
        endpoint: &Endpoint,
        source: &dyn ProtocolMessage,
        target: &dyn ProtocolMessage,
    ) -> Result<()> {
        let Some((source_channel, source)) = publication(source) else {
            return Ok(());
        };
        let Some((target_channel, target)) = publication(target) else {
            return Ok(());
        };
        if source_channel != target_channel {
            return Ok(());
        }
        let (source, target) = match (source, target) {
            (rpc::Publication::Request(source), rpc::Publication::Request(target))
                if source.envelope_matches(&target) =>
            {
                (source.identity, target.identity)
            }
            (
                rpc::Publication::Callback(source, source_value),
                rpc::Publication::Callback(target, target_value),
            ) if source != target && same_callback_body(&source_value, &target_value) => {
                (source, target)
            }
            _ => return Ok(()),
        };
        if source.namespace != target.namespace {
            return Ok(());
        }
        // Redis Pub/Sub spans logical databases. The endpoint and channel
        // identify the bus, while the full tuple identifies one invocation.
        let binding = self
            .endpoints
            .entry(endpoint.clone())
            .or_default()
            .entry(source_channel.clone())
            .or_default();
        ensure!(
            binding
                .targets
                .get(&source)
                .is_none_or(|identity| *identity == target)
                && binding
                    .sources
                    .get(&target)
                    .is_none_or(|identity| *identity == source),
            "Redis RPC callback identities do not map one-to-one"
        );
        binding.targets.insert(source.clone(), target.clone());
        binding.sources.insert(target, source);
        Ok(())
    }

    pub fn translate_callback(
        &self,
        endpoint: &Endpoint,
        encoder: &dyn MessageEncoder,
        values: &mut BTreeMap<String, Bytes>,
    ) -> Result<()> {
        let Some(message) = encoder
            .as_any()
            .and_then(|encoder| encoder.downcast_ref::<NotificationMessage>())
        else {
            return Ok(());
        };
        let Some(source) = message.callback() else {
            return Ok(());
        };
        let Some(target) = self
            .endpoints
            .get(endpoint)
            .and_then(|channels| channels.get(message.channel()))
            .and_then(|binding| binding.targets.get(&source))
            .filter(|target| **target != source)
        else {
            return Ok(());
        };
        let payload = values
            .get_mut("/payload")
            .context("Redis RPC callback has no delivered payload")?;
        let (identity, callback) =
            rpc::callback(payload)?.context("Redis RPC callback changed its validated envelope")?;
        ensure!(
            identity == source || &identity == target,
            "Redis RPC callback changed its validated identity"
        );
        if &identity != target {
            *payload = rpc::render_callback(callback, target)?.into();
        }
        Ok(())
    }
}

fn publication(message: &dyn ProtocolMessage) -> Option<(&Bytes, rpc::Publication)> {
    let request = message.as_any()?.downcast_ref::<RequestMessage>()?;
    let [channel, payload] = request.args.as_slice() else {
        return None;
    };
    if request.command != "PUBLISH" {
        return None;
    }
    Some((channel, rpc::publication(channel, payload).ok().flatten()?))
}

fn same_callback_body(source: &serde_json::Value, target: &serde_json::Value) -> bool {
    let (Some(source), Some(target)) = (source.as_object(), target.as_object()) else {
        return false;
    };
    source.len() == target.len()
        && source.iter().all(|(key, value)| {
            matches!(key.as_str(), "host_id" | "sid" | "id") || target.get(key) == Some(value)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn directly_published_callback_can_be_replayed_after_other_requests() -> Result<()> {
        let source_host = "11111111111141118111111111111111";
        let target_host = "22222222222242228222222222222222";
        let channel = Bytes::from_static(b"events");
        let payload = |host, sid, id, result| {
            Bytes::from(
                serde_json::to_vec(&json!({
                    "method":"callback", "host_id":host, "sid":sid, "namespace":"/work",
                    "id":id, "args":[result],
                }))
                .unwrap(),
            )
        };
        let source = payload(source_host, "source", 1, "ok");
        let target = payload(target_host, "target", 3, "ok");
        let publish = |body: Bytes| RequestMessage {
            observation: None,
            command: "PUBLISH".into(),
            args: vec![channel.clone(), body],
            resp_version: 2,
            database: 0,
            username: None,
        };
        let source_publish = publish(source.clone());
        let endpoint = Endpoint {
            host: "redis.test".into(),
            port: 6379,
        };
        let message = NotificationMessage::decode(
            crate::encode_array(&[b"message", &channel, &source]).into(),
        )?;
        let mut values = BTreeMap::from([("/payload".into(), source.clone())]);
        let mut bindings = RpcBindings::default();
        bindings.observe_publish(
            &endpoint,
            &source_publish,
            &publish(payload(target_host, "target", 3, "different")),
        )?;
        bindings.translate_callback(&endpoint, &message, &mut values)?;
        assert_eq!(values["/payload"], source);

        bindings.observe_publish(&endpoint, &source_publish, &publish(target.clone()))?;
        let mut unrelated = publish(Bytes::new());
        unrelated.command = "HSCAN".into();
        bindings.observe_publish(&endpoint, &unrelated, &unrelated)?;
        bindings.translate_callback(&endpoint, &message, &mut values)?;
        assert_eq!(rpc::callback(&values["/payload"])?, rpc::callback(&target)?);
        Ok(())
    }

    #[test]
    fn recorded_callback_uses_the_matching_admitted_publisher_identity() {
        let source_host = uuid::Uuid::from_u128(0x11111111111141118111111111111111)
            .simple()
            .to_string();
        let target_host = uuid::Uuid::from_u128(0x22222222222242228222222222222222)
            .simple()
            .to_string();
        let publish = |host: &str, sid: &str, id: u64| RequestMessage {
            observation: None,
            command: "PUBLISH".into(),
            args: vec![
                Bytes::from_static(b"jobs"),
                serde_json::to_vec(&json!({
                    "method": "emit", "host_id": host, "room": sid, "namespace": "/work",
                    "event": "update", "data": [{}], "binary": false,
                    "callback": [sid, "/work", id],
                }))
                .unwrap()
                .into(),
            ],
            resp_version: 2,
            database: 2,
            username: None,
        };
        let source = publish(&source_host, "source", 1);
        let target = publish(&target_host, "target", 3);
        let endpoint = Endpoint {
            host: "redis.test".into(),
            port: 6379,
        };
        let wrong_endpoint = Endpoint {
            port: 6380,
            ..endpoint.clone()
        };
        let callback = json!({
            "method": "callback", "host_id": source_host, "namespace": "/work",
            "sid": "source", "id": 1, "args": [{"success": true, "result": "unchanged"}],
        });
        let payload = serde_json::to_vec(&callback).unwrap();
        let notification = |channel: &[u8]| {
            NotificationMessage::decode(
                crate::encode_array(&[b"pmessage", b"job*", channel, &payload]).into(),
            )
            .unwrap()
        };
        let message = notification(b"jobs");
        let unrelated = notification(b"jobs-other");
        let mut values = BTreeMap::from([("/payload".into(), Bytes::copy_from_slice(&payload))]);
        let mut bindings = RpcBindings::default();
        bindings
            .translate_callback(&endpoint, &message, &mut values)
            .unwrap();
        assert_eq!(values["/payload"].as_ref(), payload.as_slice());
        assert!(message.prefetch_packet(&values).unwrap().is_none());

        bindings
            .observe_publish(&endpoint, &source, &target)
            .unwrap();
        bindings
            .translate_callback(&endpoint, &unrelated, &mut values)
            .unwrap();
        bindings
            .translate_callback(&wrong_endpoint, &message, &mut values)
            .unwrap();
        assert_eq!(values["/payload"].as_ref(), payload.as_slice());
        assert!(
            bindings
                .observe_publish(&endpoint, &source, &publish(&target_host, "target", 4))
                .is_err()
        );

        bindings
            .translate_callback(&endpoint, &message, &mut values)
            .unwrap();
        let wire = message.encode(&values).unwrap();
        let push = crate::parse_pubsub_push(&wire).unwrap().unwrap();
        assert_eq!(push.subject, b"job*");
        assert_eq!(push.channel, b"jobs");
        let (identity, rendered) = rpc::callback(&push.payload).unwrap().unwrap();
        assert_eq!(identity.host, target_host);
        assert_eq!(identity.sid, "target");
        assert_eq!(identity.id, 3);
        assert_eq!(rendered["args"], callback["args"]);
        assert_eq!(rendered["namespace"], callback["namespace"]);
    }
}
