//! Bind declared scalar identities to proven SQL origins on both sides of an exchange.
use std::{borrow::Cow, sync::Arc};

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
use crate::model::MysqlValue;
use crate::{sql::field_bindings::FieldIdentity, value_rules::fields};

fn scalar(value: &MysqlValue) -> Result<Option<Cow<'_, serde_json::Value>>> {
    if value.kind == "null" {
        return Ok(None);
    }
    if let Some(value) = &value.value {
        return Ok(Some(Cow::Borrowed(value)));
    }
    fields::scalar_bytes(value)?
        .map(|bytes| Ok(Cow::Owned(serde_json::from_slice(&bytes)?)))
        .transpose()
}

pub fn response_field_bindings<'a>(
    source: &dyn ProtocolMessage,
    clock: Option<DateTime<Utc>>,
    metadata: &dyn RuleMetadata,
    field: impl Fn(&FieldIdentity) -> Result<Option<&'a GlobalField>>,
) -> Result<Vec<RuleBinding>> {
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
        let Some(field @ (GlobalField::Time { .. } | GlobalField::Identity { .. })) =
            field(&origin)?
        else {
            continue;
        };
        if clock.is_none() && matches!(field, GlobalField::Time { .. }) {
            continue;
        }
        for (row, values) in response.rows.iter().enumerate() {
            let Some(value) = scalar(&values[column])? else {
                continue;
            };
            let mut contract =
                field.select_contract_with_registry(&value, clock, metadata.policies())?;
            let kind = match &mut contract {
                FieldContract::Time {
                    relation, anchor, ..
                } => {
                    *relation = TimeRelation::PreserveOffset;
                    *anchor = TimeAnchor::DependencyRequestStart;
                    "time"
                }
                FieldContract::Identity { .. } => "identity",
                _ => continue,
            };
            bindings.push(RuleBinding {
                rule: Arc::new(ValueRule {
                    id: format!("global.mysql.response-{kind}.{row}.{column}"),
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

/// Associate direct literals and parameters with their physical columns. An
/// inferred position alone cannot supply the Target value on a later SELECT.
pub fn request_identity_bindings<'a>(
    request: &crate::message::RequestMessage,
    metadata: &dyn RuleMetadata,
    field: impl Fn(&FieldIdentity) -> Result<Option<&'a GlobalField>>,
) -> Result<Vec<RuleBinding>> {
    use crate::sql::{self, Token};
    if !matches!(request.command.as_str(), "COM_QUERY" | "COM_STMT_EXECUTE") {
        return Ok(Vec::new());
    }
    let Some(tokens) = request.sql.as_deref().and_then(sql::tokens_shared) else {
        return Ok(Vec::new());
    };
    let Some(analysis) = sql::field_bindings::analyze(&tokens, request.database.as_deref()) else {
        return Ok(Vec::new());
    };
    let mut bindings = Vec::new();
    let (mut literal, mut parameter) = (0, 0);
    for (position, token) in tokens.iter().enumerate() {
        let (kind, index) = match token {
            Token::Placeholder => {
                parameter += 1;
                ("parameter", parameter - 1)
            }
            token if token.is_value() => {
                literal += 1;
                ("literal", literal - 1)
            }
            _ => continue,
        };
        let Some(origin) = analysis.at_token(position) else {
            continue;
        };
        let Some(field @ GlobalField::Identity { .. }) = field(origin)? else {
            continue;
        };
        let value = match token {
            Token::Placeholder => {
                let Some(param) = request.params.as_ref().and_then(|params| params.get(index))
                else {
                    continue;
                };
                let Some(value) = scalar(param)? else {
                    continue;
                };
                value
            }
            Token::Bytes(bytes) => {
                let Ok(value) = std::str::from_utf8(bytes) else {
                    continue;
                };
                Cow::Owned(serde_json::Value::String(value.to_owned()))
            }
            Token::Number(number) => Cow::Owned(serde_json::from_str(number)?),
            _ => continue,
        };
        let contract = field.select_contract_with_registry(&value, None, metadata.policies())?;
        if matches!(contract, FieldContract::Identity { .. }) {
            bindings.push(RuleBinding {
                rule: Arc::new(ValueRule {
                    id: format!("global.mysql.request-identity.{position}"),
                    contract,
                }),
                selector: json!({"kind":kind,"index":index}),
                codec: Codec::Scalar,
                pointer: String::new(),
            });
        }
    }
    Ok(bindings)
}
