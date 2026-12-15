//! Explicit contracts for reusable recorded requests, before candidate admission.
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use traffic_contract::{
    codec::Codec,
    rule::{FieldContract, TimeAnchor},
};
use traffic_engine_config::config::reviewed_requests::{
    RequestPolicies, RequestPolicy, present_publish_fields,
};
use traffic_policy_value::formats::sigv4_expiry::Declaration;
use traffic_policy_value::{RuleBinding, ValueRule};
use traffic_protocol::{connection::RecordedExchange, message::ProtocolMessage};
use traffic_protocol_http::message::RequestMessage as HttpRequest;
use traffic_protocol_mysql::message::RequestMessage as MysqlRequest;
use traffic_protocol_redis::message::RequestMessage;

pub(super) fn sigv4_expiries(
    policies: &RequestPolicies,
    request: Option<&dyn ProtocolMessage>,
) -> Vec<Declaration> {
    let Some(request) = request
        .and_then(ProtocolMessage::as_any)
        .and_then(|request| request.downcast_ref::<RequestMessage>())
    else {
        return Vec::new();
    };
    let [channel, payload] = request.args.as_slice() else {
        return Vec::new();
    };
    if request.command != "PUBLISH"
        || !policies.values().any(|policy| {
            matches!(policy, RequestPolicy::RedisSigv4Expiry {channel: expected, ..}
                if expected.as_bytes() == channel.as_ref())
        })
    {
        return Vec::new();
    }
    let Ok(message) = serde_json::from_slice(payload) else {
        return Vec::new();
    };
    policies
        .values()
        .filter_map(|policy| policy.sigv4_expiry(channel, &message).cloned())
        .collect()
}

pub(super) fn http_query_bindings(
    policies: &RequestPolicies,
    exchange: &RecordedExchange,
) -> Result<Vec<RuleBinding>> {
    let Some(request) = exchange
        .request()
        .and_then(ProtocolMessage::as_any)
        .and_then(|message| message.downcast_ref::<HttpRequest>())
    else {
        return Ok(Vec::new());
    };
    let mut bindings = Vec::new();
    for (id, policy) in policies {
        let RequestPolicy::HttpQuery(query) = policy else {
            continue;
        };
        if !query.matches(&exchange.endpoint, &request.method, &request.uri) {
            continue;
        }
        for name in query.names() {
            let contract = if let Some(limit) = query.session_timestamp_ms.get(name) {
                FieldContract::Policy(serde_json::from_value(json!({
                    "id": "dynamic_timestamp",
                    "options": {"format":"unix_milliseconds", "session_clock_text":true, "max_difference_ms":limit}
                }))?)
            } else {
                FieldContract::Exact
            };
            let selector = json!({"kind":"query_parameter","name":name});
            ensure!(
                !bindings
                    .iter()
                    .any(|binding: &RuleBinding| binding.selector == selector),
                "overlapping reviewed HTTP query policies for {name} ({id})"
            );
            bindings.push(RuleBinding {
                rule: Arc::new(ValueRule {
                    id: format!("reviewed-request:{id}:{name}"),
                    contract,
                }),
                selector,
                codec: Codec::registered("string", Value::Null)?,
                pointer: String::new(),
            });
        }
    }
    Ok(bindings)
}

pub(super) fn bindings(
    policies: &RequestPolicies,
    exchange: &RecordedExchange,
) -> Result<Option<Vec<RuleBinding>>> {
    if policies.is_empty() {
        return Ok(None);
    }
    let Some(request) = exchange.request().and_then(ProtocolMessage::as_any) else {
        return Ok(None);
    };
    match exchange.reference.protocol() {
        "redis" => match request.downcast_ref::<RequestMessage>() {
            Some(request) => redis_bindings(policies, request),
            None => Ok(None),
        },
        "mysql" => match request.downcast_ref::<MysqlRequest>() {
            Some(request) => mysql_bindings(policies, request),
            None => Ok(None),
        },
        _ => Ok(None),
    }
}

fn mysql_bindings(
    policies: &RequestPolicies,
    request: &MysqlRequest,
) -> Result<Option<Vec<RuleBinding>>> {
    let Some(sql) = request.sql.as_deref() else {
        return Ok(None);
    };
    if request.command != "COM_QUERY" || request.params.is_some() {
        return Ok(None);
    }
    let mut matching = policies
        .iter()
        .filter(|(_, policy)| policy.matches_mysql_query(request.database.as_deref(), sql));
    let Some((id, _)) = matching.next() else {
        return Ok(None);
    };
    ensure!(
        matching.next().is_none(),
        "overlapping reviewed MySQL query policies ({id})"
    );
    // Explicit empty bindings compare every native literal exactly.
    Ok(Some(Vec::new()))
}

fn redis_bindings(
    policies: &RequestPolicies,
    request: &RequestMessage,
) -> Result<Option<Vec<RuleBinding>>> {
    let [channel, payload] = request.args.as_slice() else {
        return Ok(None);
    };
    if request.command != "PUBLISH"
        || !policies.values().any(|policy| {
            matches!(policy,
            RequestPolicy::RedisPublish { channel: expected, .. }
                if expected.as_bytes() == channel.as_ref())
        })
    {
        return Ok(None);
    }
    let Ok(message) = serde_json::from_slice::<Value>(payload) else {
        return Ok(None);
    };
    let mut matching = policies
        .iter()
        .filter(|(_, policy)| policy.matches_publish(channel, &message));
    let Some((id, RequestPolicy::RedisPublish { fields, .. })) = matching.next() else {
        return Ok(None);
    };
    ensure!(
        matching.next().is_none(),
        "overlapping reviewed request policies for Redis PUBLISH ({id})"
    );
    ensure!(
        !policies
            .values()
            .any(|policy| policy.sigv4_expiry(channel, &message).is_some()),
        "reviewed Redis PUBLISH policy {id} overlaps a signed expiry policy"
    );
    let binding = |pointer: &str, mut contract: FieldContract| {
        if let FieldContract::Time { anchor, .. } = &mut contract {
            *anchor = TimeAnchor::DependencyRequestStart;
        }
        RuleBinding {
            rule: Arc::new(ValueRule {
                id: format!("reviewed-request:{id}:{pointer}"),
                contract,
            }),
            selector: json!({"kind":"argument","index":1}),
            codec: Codec::Json,
            pointer: pointer.to_owned(),
        }
    };
    let mut bindings = Vec::new();
    for field in present_publish_fields(fields, &message) {
        let (pointer, contract) = field.with_context(|| format!("reviewed request policy {id}"))?;
        bindings.push(binding(pointer, contract.clone()));
    }
    if bindings.is_empty() {
        bindings.push(binding("", FieldContract::Exact));
    }
    Ok(Some(bindings))
}

pub(super) fn bind_hash_fields(
    policies: &RequestPolicies,
    source: &dyn ProtocolMessage,
    bindings: &mut Vec<RuleBinding>,
) -> Result<()> {
    let Some(request) = source
        .as_any()
        .and_then(|m| m.downcast_ref::<RequestMessage>())
    else {
        return Ok(());
    };
    if !request.command.starts_with('H') {
        return Ok(());
    }
    for (id, policy) in policies {
        let RequestPolicy::RedisHashField {
            field_prefix,
            identity,
            ..
        } = policy
        else {
            continue;
        };
        for index in policy.hash_field_indices(&request.command, &request.args) {
            let selector = json!({"kind":"argument","index":index});
            ensure!(
                !bindings.iter().any(|binding| binding.selector == selector),
                "overlapping reviewed Redis hash policies for argument {index} ({id})"
            );
            bindings.push(RuleBinding {
                rule: Arc::new(ValueRule {
                    id: format!("reviewed-request:{id}:{index}"),
                    contract: identity.clone(),
                }),
                selector,
                codec: Codec::registered("string", json!({"prefix":field_prefix,"suffix":""}))?,
                pointer: String::new(),
            });
        }
    }
    Ok(())
}
