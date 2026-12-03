//! Explicit contracts for reusable recorded requests, before candidate admission.
use std::sync::Arc;

use anyhow::{Result, ensure};
use serde_json::{Value, json};
use traffic_contract::{
    codec::Codec,
    rule::{FieldContract, TimeAnchor},
};
use traffic_engine_config::config::reviewed_requests::{RequestPolicies, RequestPolicy};
use traffic_policy_value::{RuleBinding, ValueRule};
use traffic_protocol::{connection::RecordedExchange, message::ProtocolMessage};
use traffic_protocol_mysql::message::RequestMessage as MysqlRequest;
use traffic_protocol_redis::message::RequestMessage;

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
    if fields.is_empty() {
        return Ok(Some(vec![binding("", FieldContract::Exact)]));
    }
    fields
        .iter()
        .map(|(pointer, field)| {
            let selected = message.pointer(pointer);
            ensure!(
                selected.is_some_and(|v| !v.is_array() && !v.is_object()),
                "reviewed request policy {id} requires a scalar at {pointer}"
            );
            Ok(binding(pointer, field.clone()))
        })
        .collect::<Result<Vec<_>>>()
        .map(Some)
}
