//! RESP request locations and encoding for framework-owned value rules.
use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use serde::Deserialize;
use serde_json::{Value, json};
use traffic_model::observation::RequestObservation;
use traffic_protocol::connection::Operation;
use traffic_protocol::message::{
    CacheKeySlot, MessageEncoder, ProjectedMessage, ProjectedValue, ProtocolMessage, ReplayReadKeys,
};

mod response;
pub use response::ResponseMessage;
mod request_evidence;

#[derive(Clone)]
pub struct RequestMessage {
    pub command: String,
    pub observation: Option<RequestObservation>,
    pub args: Vec<Bytes>,
    pub resp_version: u8,
    pub database: i64,
    pub username: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RequestLocation {
    Request,
    Argument { index: usize },
    Key,
    HashField,
    Value,
}

impl ProtocolMessage for RequestMessage {
    fn request_observation(&self) -> Option<&RequestObservation> {
        self.observation.as_ref()
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn project(&self) -> Result<ProjectedMessage> {
        Ok(ProjectedMessage {
            structure: json!({"command":self.command.to_ascii_uppercase(), "arguments":self.args.len(),
                "resp_version":self.resp_version, "database":self.database, "username":self.username}),
            values: self
                .args
                .iter()
                .enumerate()
                .map(|(index, value)| (location(index), ProjectedValue::bytes(value.clone())))
                .collect(),
        })
    }

    fn replay_read_keys(&self) -> Option<ReplayReadKeys<'_>> {
        self.independent_read_keys()
    }

    fn replay_has_correlated_callback(&self) -> bool {
        let [channel, payload] = self.args.as_slice() else {
            return false;
        };
        self.command == "PUBLISH"
            && crate::socketio_rpc::request_payload(channel, payload).is_ok_and(|rpc| rpc.is_some())
    }

    fn replay_read_witness_bytes(&self) -> Option<usize> {
        // Ignore writes and bound the work even for an unusually wide HMGET.
        self.independent_read_keys()?;
        (self.args.len() <= 64).then(|| {
            std::mem::size_of::<Self>()
                + self.command.capacity()
                + self.username.as_ref().map_or(0, String::capacity)
                + self.args.capacity() * std::mem::size_of::<Bytes>()
                + self.args.iter().map(Bytes::len).sum::<usize>()
        })
    }

    fn replay_writes_single_cache_key(&self) -> bool {
        self.writes_single_cache_key()
    }

    fn replay_has_isolated_storage(&self) -> bool {
        self.independent_read_keys().is_some() || self.writes_single_cache_key()
    }

    fn replay_can_pass_with_read(&self, read: &ReplayReadKeys<'_>) -> bool {
        if matches!(self.command.as_str(), "PUBLISH" | "SPUBLISH") && self.args.len() == 2 {
            // The notification and its reply stay ordered. Publishing does
            // not access the keyspace used by the early read.
            return true;
        }
        // PFCOUNT can update the cached cardinality in the stored value.
        if self.command == "PFCOUNT"
            || crate::access::classify(&self.command, &self.args) != Operation::Read
        {
            return false;
        }
        let Ok(database) = u64::try_from(self.database) else {
            return false;
        };
        let Ok(mut keys) = crate::key_slots::key_positions(&self.command, &self.args) else {
            return false;
        };
        // Global reads and commands without a proven key layout stay ordered.
        let Some(first) = keys.next() else {
            return false;
        };
        database != read.namespace
            || std::iter::once(first)
                .chain(keys)
                .all(|index| !read.keys.contains(&self.args[index]))
    }

    fn document_slots(&self) -> Result<Option<Vec<String>>> {
        // Redis can record and replay a server error for malformed arguments.
        let values =
            crate::value_rules::request_values(&self.command.to_ascii_uppercase(), &self.args)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|field| field.argument.map(location))
                .collect();
        Ok(Some(values))
    }

    fn position_operation(&self) -> &str {
        &self.command
    }

    fn review_positions(&self) -> BTreeMap<String, String> {
        let Some((digest, first_argument)) = super::script::review_scope(&self.command, &self.args)
        else {
            return BTreeMap::new();
        };
        (first_argument..self.args.len())
            .enumerate()
            .map(|(offset, index)| {
                (
                    location(index),
                    format!("redis/{digest}/argv/{}", offset + 1),
                )
            })
            .collect()
    }

    fn cache_key_slot(&self) -> Result<Option<CacheKeySlot>> {
        let command = self.command.to_ascii_uppercase();
        Ok(crate::key_slots::key_positions(&command, &self.args)
            .ok()
            .and_then(|mut keys| keys.next())
            .map(|index| CacheKeySlot {
                location: location(index),
                namespace: self.database.to_string(),
            }))
    }

    fn position_kind(&self) -> &'static str {
        "redis.request"
    }

    fn position_context(&self, _: &ProjectedMessage) -> Result<String> {
        let command = self.command.to_ascii_uppercase();
        let keys = crate::key_slots::key_positions(&command, &self.args)?;
        use sha2::{Digest, Sha256};
        let mut digest = Sha256::new();
        let mut add = |value: &[u8]| {
            digest.update((value.len() as u64).to_le_bytes());
            digest.update(value);
        };
        add(&self.database.to_le_bytes());
        if matches!(command.as_str(), "EVAL" | "EVALSHA")
            && let Some(script) = self.args.first()
        {
            add(script);
        }
        for key in keys {
            add(&self.args[key]);
        }
        Ok(format!("{:x}", digest.finalize()))
    }

    fn locate(&self, selector: &Value) -> Result<Vec<String>> {
        let selector: RequestLocation = serde_json::from_value(selector.clone())?;
        let command = self.command.to_ascii_uppercase();
        let indices = match selector {
            RequestLocation::Request => (0..self.args.len()).collect(),
            RequestLocation::Argument { index } => {
                ensure!(
                    index < self.args.len(),
                    "Redis argument selector is out of range"
                );
                vec![index]
            }
            RequestLocation::Key => crate::key_slots::key_indices(&command, &self.args)?,
            RequestLocation::HashField => match command.as_str() {
                "HSET" | "HMSET" => {
                    ensure!(
                        self.args.len() >= 3 && self.args.len() % 2 == 1,
                        "Redis hash field/value pairs are incomplete"
                    );
                    (1..self.args.len()).step_by(2).collect()
                }
                "HGET" | "HDEL" | "HMGET" | "HEXISTS" => {
                    ensure!(self.args.len() >= 2, "Redis hash fields are absent");
                    (1..self.args.len()).collect()
                }
                _ => Vec::new(),
            },
            RequestLocation::Value => crate::value_rules::request_values(&command, &self.args)?
                .into_iter()
                .filter_map(|field| field.argument)
                .collect(),
        };
        Ok(indices.into_iter().map(location).collect())
    }

    fn evidence(&self, query: &Value) -> Result<Value> {
        let projected = self.project()?;
        let arguments = self
            .locate(query)?
            .into_iter()
            .map(|location| {
                let capture = traffic_model::capture::capture_body(
                    &projected.values[&location].bytes,
                    usize::MAX,
                );
                json!({"location":location, "capture":capture})
            })
            .collect::<Vec<_>>();
        Ok(json!({"command":self.command, "database":self.database, "arguments":arguments}))
    }

    fn encode_request_evidence(&self, _: &ProjectedMessage) -> Result<Vec<u8>> {
        request_evidence::encode(self)
    }
}

impl MessageEncoder for RequestMessage {
    fn encode(&self, values: &BTreeMap<String, Bytes>) -> Result<Bytes> {
        ensure!(
            values.len() == self.args.len(),
            "Redis encoding changes argument cardinality"
        );
        let command = self.command.as_bytes();
        let mut parts = vec![command];
        for index in 0..self.args.len() {
            parts.push(
                values
                    .get(&location(index))
                    .context("Redis encoding has no argument value")?
                    .as_ref(),
            );
        }
        Ok(crate::encode_array(&parts).into())
    }
}

impl RequestMessage {
    /// Select an exact single-key EVAL envelope before binding any ARGV.
    pub fn matches_single_key_eval(&self, key: &str, sha256: &str) -> bool {
        self.command.eq_ignore_ascii_case("EVAL")
            && crate::script::matches_eval(
                self.args.len(),
                |index| self.args.get(index).map(Bytes::as_ref),
                sha256,
                &[key],
            )
    }
}

pub(crate) fn location(index: usize) -> String {
    format!("/args/{index}")
}
