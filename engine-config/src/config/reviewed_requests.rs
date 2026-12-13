//! Reviewed request rules are shared by recordings of one Target repository.
use std::{collections::BTreeMap, fs, io::Read, path::Path};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use traffic_contract::rule::{FieldContract, IdentityFormat};
use traffic_policy_value::formats::sigv4_expiry::Declaration;
use traffic_protocol_mysql::{sql, value_template};
use traffic_protocol_redis::recorded::RecordedCapture;

use super::REVIEWED_POLICY_PATH;

mod http_query;
pub use http_query::HttpQueryPolicy;

pub type RequestPolicies = BTreeMap<String, RequestPolicy>;

/// Exact fields use the recorded presence. Mapping contracts require a value.
pub fn present_publish_fields<'a>(
    fields: &'a BTreeMap<String, FieldContract>,
    message: &'a Value,
) -> impl Iterator<Item = Result<(&'a str, &'a FieldContract)>> {
    fields
        .iter()
        .filter_map(move |(pointer, field)| match message.pointer(pointer) {
            Some(value) if !value.is_array() && !value.is_object() => {
                Some(Ok((pointer.as_str(), field)))
            }
            None if matches!(field, FieldContract::Exact) => None,
            _ => Some(Err(anyhow::anyhow!("requires a scalar at {pointer}"))),
        })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RequestPolicy {
    RedisHashField {
        key_prefix: String,
        field_prefix: String,
        identity: FieldContract,
    },
    RedisPublish {
        channel: String,
        when: BTreeMap<String, Value>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        fields: BTreeMap<String, FieldContract>,
    },
    MysqlQuery {
        database: String,
        sql: String,
    },
    HttpQuery(HttpQueryPolicy),
    RedisSigv4Expiry {
        channel: String,
        when: BTreeMap<String, Value>,
        expiry: Declaration,
    },
}

#[derive(Deserialize)]
struct Ledger {
    version: u32,
    #[serde(default)]
    request_matching: RequestPolicies,
}

const MAX_LEDGER_BYTES: u64 = 64 * 1024 * 1024;

pub fn load(root: &Path) -> Result<RequestPolicies> {
    let path = root.join(REVIEWED_POLICY_PATH);
    let mut file = match fs::File::open(&path) {
        Ok(file) => file.take(MAX_LEDGER_BYTES + 1),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_LEDGER_BYTES,
        "reviewed policy exceeds size limit"
    );
    decode(&bytes).with_context(|| format!("parse {}", path.display()))
}

pub fn decode(bytes: &[u8]) -> Result<RequestPolicies> {
    let ledger: Ledger = serde_yaml::from_slice(bytes)?;
    ensure!(
        ledger.version == 2 || ledger.request_matching.is_empty(),
        "reviewed request policies require version 2"
    );
    validate(&ledger.request_matching)?;
    Ok(ledger.request_matching)
}

pub fn validate(policies: &RequestPolicies) -> Result<()> {
    ensure!(policies.len() <= 1024, "too many reviewed request policies");
    for (id, policy) in policies {
        ensure!(valid_label(id), "invalid reviewed request policy ID");
        let (channel, when, fields) = match policy {
            RequestPolicy::RedisHashField {
                key_prefix,
                field_prefix,
                identity,
            } => {
                ensure!(
                    [key_prefix, field_prefix].iter().all(|v| !v.is_empty()
                        && v.len() <= 512
                        && !v.chars().any(char::is_control)),
                    "invalid Redis hash selector {id}"
                );
                let FieldContract::Identity { prefix, format } = identity else {
                    anyhow::bail!("Redis hash fields require identity {id}")
                };
                validate_identity(id, prefix, format)?;
                continue;
            }
            RequestPolicy::RedisPublish {
                channel,
                when,
                fields,
            } => (channel, when, fields),
            RequestPolicy::MysqlQuery { database, sql } => {
                ensure!(valid_label(database), "invalid reviewed MySQL database");
                value_template::validate_selector(sql, &[], &[], None).with_context(|| {
                    format!("invalid SQL selector in reviewed request policy {id}")
                })?;
                continue;
            }
            RequestPolicy::HttpQuery(query) => {
                query
                    .validate()
                    .with_context(|| format!("reviewed request policy {id}"))?;
                continue;
            }
            RequestPolicy::RedisSigv4Expiry {
                channel,
                when,
                expiry,
            } => {
                validate_publish_selector(id, channel, when)?;
                expiry
                    .validate()
                    .with_context(|| format!("reviewed request policy {id}"))?;
                continue;
            }
        };
        validate_publish_selector(id, channel, when)?;
        ensure!(
            fields.len() <= 64,
            "too many dynamic fields in reviewed request policy {id}"
        );
        for (pointer, field) in fields {
            traffic_contract::path::validate_pointer(pointer, false)?;
            ensure!(
                !pointer.is_empty() && !when.contains_key(pointer),
                "reviewed request policy {id} changes a selector or the entire message"
            );
            match field {
                FieldContract::Exact => (),
                FieldContract::Time { .. } => {
                    field.time().expect("time contract").offset()?;
                }
                FieldContract::Identity { prefix, format } => {
                    validate_identity(id, prefix, format)?;
                }
                _ => anyhow::bail!("unsupported field contract in reviewed request policy {id}"),
            }
        }
    }
    Ok(())
}

fn validate_identity(id: &str, prefix: &str, format: &IdentityFormat) -> Result<()> {
    ensure!(
        prefix.len() <= 512 && !prefix.chars().any(char::is_control),
        "invalid identity prefix in reviewed request policy {id}"
    );
    match format {
        IdentityFormat::String | IdentityFormat::Decimal | IdentityFormat::Uuid => {}
        IdentityFormat::BoundedString(size)
        | IdentityFormat::Hex(size)
        | IdentityFormat::Base64Url(size) => {
            ensure!(
                (1..=1024).contains(size),
                "invalid identity length in reviewed request policy {id}"
            );
        }
        IdentityFormat::Jwt => {
            anyhow::bail!("JWT comparison requires its own trusted policy")
        }
    }
    Ok(())
}

impl RequestPolicy {
    pub fn hash_field_indices<B: AsRef<[u8]>>(&self, command: &str, args: &[B]) -> Vec<usize> {
        let Self::RedisHashField {
            key_prefix,
            field_prefix,
            identity: FieldContract::Identity { prefix, .. },
        } = self
        else {
            return Vec::new();
        };
        let step = match command {
            "HGET" | "HMGET" | "HDEL" | "HEXISTS" | "HSTRLEN" => 1,
            "HSET" | "HMSET" | "HSETNX" => 2,
            _ => return Vec::new(),
        };
        if !args
            .first()
            .is_some_and(|key| key.as_ref().starts_with(key_prefix.as_bytes()))
        {
            return Vec::new();
        }
        (1..args.len())
            .step_by(step)
            .filter(|&index| {
                args[index]
                    .as_ref()
                    .strip_prefix(field_prefix.as_bytes())
                    .is_some_and(|field| field.starts_with(prefix.as_bytes()))
            })
            .collect()
    }

    pub fn matches_publish(&self, channel: &[u8], message: &Value) -> bool {
        matches!(self, Self::RedisPublish { channel: expected, when, .. }
            if expected.as_bytes() == channel && matches_message(when, message))
    }

    pub fn sigv4_expiry(&self, channel: &[u8], message: &Value) -> Option<&Declaration> {
        match self {
            Self::RedisSigv4Expiry {
                channel: expected,
                when,
                expiry,
            } if expected.as_bytes() == channel && matches_message(when, message) => Some(expiry),
            _ => None,
        }
    }

    pub fn matches_mysql_query(&self, database: Option<&str>, statement: &str) -> bool {
        let Self::MysqlQuery {
            database: expected,
            sql: template,
        } = self
        else {
            return false;
        };
        if database != Some(expected.as_str()) {
            return false;
        }
        sql::tokens_shared(template)
            .zip(sql::bounds::statement_shared(statement))
            .is_some_and(|(template, statement)| {
                template.len() == statement.len()
                    && template
                        .iter()
                        .zip(statement.iter())
                        .all(|(expected, actual)| {
                            if *expected == sql::Token::Placeholder {
                                actual.is_value()
                            } else {
                                expected == actual
                            }
                        })
            })
    }

    pub fn validate_example(&self, recorded: &Value) -> Result<()> {
        let fields = match self {
            Self::RedisHashField { .. } => {
                let args =
                    serde_json::from_value::<Vec<RecordedCapture>>(recorded["args"].clone())?
                        .iter()
                        .map(RecordedCapture::decode)
                        .collect::<Result<Vec<_>>>()?;
                ensure!(
                    recorded["event_type"] == "redis_exchange"
                        && !self
                            .hash_field_indices(
                                recorded["command"].as_str().unwrap_or_default(),
                                &args
                            )
                            .is_empty(),
                    "Redis hash selector does not select the recorded field"
                );
                return Ok(());
            }
            Self::RedisPublish { fields, .. } => fields,
            Self::MysqlQuery { .. } => {
                ensure!(
                    recorded["event_type"] == "mysql_exchange"
                        && recorded["command"] == "COM_QUERY"
                        && recorded["params"].is_null()
                        && recorded["sql"].as_str().is_some_and(|statement| {
                            self.matches_mysql_query(recorded["database"].as_str(), statement)
                        }),
                    "reviewed MySQL query policy does not select the recorded text query"
                );
                return Ok(());
            }
            Self::HttpQuery(query) => return query.validate_example(recorded),
            Self::RedisSigv4Expiry { .. } => {
                let (channel, message) = recorded_publish(recorded)?;
                let expiry = self
                    .sigv4_expiry(&channel, &message)
                    .context("reviewed SigV4 expiry policy does not select the recorded PUBLISH")?;
                ensure!(
                    !expiry.source_paths(&message)?.is_empty(),
                    "reviewed SigV4 expiry path does not select the recorded message"
                );
                return Ok(());
            }
        };
        let (channel, message) = recorded_publish(recorded)?;
        ensure!(
            self.matches_publish(&channel, &message),
            "reviewed request policy does not select the recorded example"
        );
        for field in present_publish_fields(fields, &message) {
            field.context("recorded PUBLISH")?;
        }
        Ok(())
    }
}

fn matches_message(when: &BTreeMap<String, Value>, message: &Value) -> bool {
    when.iter()
        .all(|(pointer, value)| message.pointer(pointer) == Some(value))
}

fn recorded_publish(recorded: &Value) -> Result<(Vec<u8>, Value)> {
    ensure!(
        recorded["event_type"] == "redis_exchange" && recorded["command"] == "PUBLISH",
        "reviewed Redis PUBLISH policy requires a recorded PUBLISH request"
    );
    let [channel, payload] =
        serde_json::from_value::<[RecordedCapture; 2]>(recorded["args"].clone())?;
    let message = traffic_codec_json::parse(&payload.decode()?)
        .context("recorded PUBLISH has no JSON message")?;
    Ok((channel.decode()?, message))
}

fn validate_publish_selector(
    id: &str,
    channel: &str,
    when: &BTreeMap<String, Value>,
) -> Result<()> {
    ensure!(valid_label(channel), "invalid reviewed Redis channel");
    ensure!(
        (1..=32).contains(&when.len()),
        "reviewed request policy {id} requires 1..32 message selectors"
    );
    for (pointer, value) in when {
        traffic_contract::path::validate_pointer(pointer, false)?;
        ensure!(
            !pointer.is_empty()
                && !value.is_object()
                && !value.is_array()
                && value.to_string().len() <= 512,
            "reviewed request policy {id} requires bounded scalar selectors"
        );
    }
    Ok(())
}

fn valid_label(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}
