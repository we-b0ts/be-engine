//! Reviewed request rules are shared by recordings of one Target repository.
use std::{collections::BTreeMap, fs, io::Read, path::Path};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use traffic_contract::rule::{FieldContract, IdentityFormat};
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
        };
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
                    ensure!(
                        prefix.len() <= 512 && !prefix.chars().any(char::is_control),
                        "invalid identity prefix in reviewed request policy {id}"
                    );
                    match format {
                        IdentityFormat::String | IdentityFormat::Decimal | IdentityFormat::Uuid => {
                            ()
                        }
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
                }
                _ => anyhow::bail!("unsupported field contract in reviewed request policy {id}"),
            }
        }
    }
    Ok(())
}

impl RequestPolicy {
    pub fn matches_publish(&self, channel: &[u8], message: &Value) -> bool {
        matches!(self, Self::RedisPublish { channel: expected, when, .. }
            if expected.as_bytes() == channel && when
                .iter()
                .all(|(pointer, value)| message.pointer(pointer) == Some(value)))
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
        };
        ensure!(
            recorded["event_type"] == "redis_exchange" && recorded["command"] == "PUBLISH",
            "reviewed Redis PUBLISH policy requires a recorded PUBLISH request"
        );
        let [channel, payload] =
            serde_json::from_value::<[RecordedCapture; 2]>(recorded["args"].clone())?;
        let message = traffic_codec_json::parse(&payload.decode()?)
            .context("recorded PUBLISH has no JSON message")?;
        ensure!(
            self.matches_publish(&channel.decode()?, &message),
            "reviewed request policy does not select the recorded example"
        );
        for field in present_publish_fields(fields, &message) {
            field.context("recorded PUBLISH")?;
        }
        Ok(())
    }
}

fn valid_label(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}
