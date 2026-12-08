//! Declared keys and subscription channels share typed identities with Redis values.
use std::sync::Arc;

use anyhow::Result;
use serde_json::{Value, json};
use traffic_contract::{codec::Codec, rule::FieldContract};
use traffic_engine_policy::policy::CompiledPolicy;
use traffic_policy_value::{RuleBinding, ValueRule};
use traffic_protocol::message::ProtocolMessage;
use traffic_protocol_redis::{key_slots, message::RequestMessage};

pub(super) fn bindings(
    policy: &CompiledPolicy,
    source: &dyn ProtocolMessage,
) -> Result<Vec<RuleBinding>> {
    let Some(redis) = policy
        .redis
        .as_ref()
        .filter(|redis| !redis.key_identities.is_empty())
    else {
        return Ok(Vec::new());
    };
    let Some(request) = source
        .as_any()
        .and_then(|message| message.downcast_ref::<RequestMessage>())
    else {
        return Ok(Vec::new());
    };

    let command = request.command.to_ascii_uppercase();
    let indices = if request.resp_version == 2
        && request.args.len() == 1
        && matches!(
            command.as_str(),
            "SUBSCRIBE" | "UNSUBSCRIBE" | "SSUBSCRIBE" | "SUNSUBSCRIBE"
        ) {
        vec![0]
    } else {
        key_slots::key_indices(&command, &request.args).unwrap_or_default()
    };
    let mut bindings = Vec::new();
    for index in indices {
        let key = &request.args[index];
        let Some(identity) = redis.key_identity(key) else {
            continue;
        };
        let Some(value) = std::str::from_utf8(key)
            .ok()
            .and_then(|key| key.strip_prefix(identity.prefix))
            .and_then(|key| key.strip_suffix(identity.suffix))
        else {
            continue;
        };
        let contract = identity.field.select_contract_with_registry(
            &Value::String(value.into()),
            None,
            traffic_extensions::policies(),
        )?;
        if !matches!(
            contract,
            FieldContract::Identity { .. } | FieldContract::Exact
        ) {
            continue;
        }
        bindings.push(RuleBinding {
            rule: Arc::new(ValueRule {
                id: format!("global.redis.key.{index}"),
                contract,
            }),
            selector: json!({"kind": "argument", "index": index}),
            codec: Codec::registered(
                "string",
                json!({"prefix": identity.prefix, "suffix": identity.suffix}),
            )?,
            pointer: String::new(),
        });
    }
    Ok(bindings)
}
