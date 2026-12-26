//! Static admission for a process publisher. Both policy and wire selectors
//! supply borrowed channel names without constructing a second rule.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum RedisPublishPredicate {
    Equals { equals: Value },
    Prefix { prefix: String },
}

pub fn validate_publish<'a>(
    name: &str,
    ports: &[u16],
    mut channels: impl ExactSizeIterator<Item = &'a str>,
    when_message: &BTreeMap<String, RedisPublishPredicate>,
) -> Result<()> {
    let mut seen_ports = HashSet::new();
    ensure!(
        (1..=64).contains(&ports.len())
            && ports
                .iter()
                .all(|port| *port != 0 && seen_ports.insert(port)),
        "process Redis PUBLISH rule {name:?} requires 1..64 unique nonzero ports"
    );
    let mut seen_channels = HashSet::new();
    ensure!(
        (1..=4096).contains(&channels.len())
            && channels.all(|channel| {
                !channel.is_empty()
                    && channel == channel.trim()
                    && channel.len() <= 512
                    && !channel.contains('*')
                    && !channel.chars().any(char::is_control)
                    && seen_channels.insert(channel)
            }),
        "process Redis PUBLISH rule {name:?} requires unique bounded exact channels without wildcards or controls"
    );
    ensure!(
        when_message.len() <= 32,
        "process Redis PUBLISH supports at most 32 message conditions"
    );
    for (pointer, predicate) in when_message {
        traffic_value::path::validate(pointer, false)?;
        match predicate {
            RedisPublishPredicate::Equals { equals } => {
                ensure!(
                    equals.to_string().len() <= 4096,
                    "Redis PUBLISH equals condition exceeds bounds"
                );
            }
            RedisPublishPredicate::Prefix { prefix } => {
                ensure!(
                    !prefix.is_empty() && prefix.len() <= 1024,
                    "Redis PUBLISH prefix condition requires 1..1024 bytes"
                );
            }
        }
    }
    Ok(())
}
