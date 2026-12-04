//! Resolve declared scalar times against the physical columns of a recorded result.
use std::sync::Arc;

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde_json::json;
use traffic_contract::{
    codec::Codec,
    compare::RuleMetadata,
    rule::{FieldContract, TimeAnchor, TimeRelation},
};
use traffic_policy_value::{RuleBinding, ValueRule, fields::GlobalField};
use traffic_protocol::message::ProtocolMessage;

use super::response::ResponseMessage;
use crate::{sql::field_bindings::FieldIdentity, value_rules::fields};

pub fn response_time_bindings<'a>(
    source: &dyn ProtocolMessage,
    clock: Option<DateTime<Utc>>,
    metadata: &dyn RuleMetadata,
    field: impl Fn(&FieldIdentity) -> Result<Option<&'a GlobalField>>,
) -> Result<Vec<RuleBinding>> {
    let Some(clock) = clock else {
        return Ok(Vec::new());
    };
    let Some(source) = source
        .as_any()
        .and_then(|source| source.downcast_ref::<ResponseMessage>())
    else {
        return Ok(Vec::new());
    };
    let response = &source.response;
    let mut bindings = Vec::new();
    for column in 0..response.columns.len() {
        let Some(origin) = fields::response_origin(response, column, None) else {
            continue;
        };
        let Some(field @ GlobalField::Time { .. }) = field(&origin)? else {
            continue;
        };
        for (row, values) in response.rows.iter().enumerate() {
            let Some(value) = fields::scalar_bytes(&values[column])? else {
                continue;
            };
            let value = serde_json::from_slice(&value)?;
            let mut contract =
                field.select_contract_with_registry(&value, Some(clock), metadata.policies())?;
            let FieldContract::Time {
                relation, anchor, ..
            } = &mut contract
            else {
                continue;
            };
            *relation = TimeRelation::PreserveOffset;
            *anchor = TimeAnchor::DependencyRequestStart;
            bindings.push(RuleBinding {
                rule: Arc::new(ValueRule {
                    id: format!("global.mysql.response-time.{row}.{column}"),
                    contract: crate::value_rules::independent_scalar_contract(contract)?,
                }),
                selector: json!({"kind":"cell", "row":row, "column":column}),
                codec: Codec::Scalar,
                pointer: String::new(),
            });
        }
    }
    Ok(bindings)
}
