//! Use ordinary value contracts inside aligned HTTP(S) query strings.
use std::collections::BTreeMap;

use anyhow::Result;
use serde_json::{Number, Value};
use traffic_contract::compare::{self, AnchorClocks, Comparison, Difference, Field, RuleMetadata};
use traffic_contract::rule::FieldContract;

use super::{Document, MAX_URL_BYTES, has_http_prefix};
use crate::fields::{FieldPlan, TimePolicy};

pub(crate) fn compare_unselected(
    source: &str,
    target: &str,
    time: &TimePolicy,
    metadata: &dyn RuleMetadata,
    clocks: AnchorClocks,
    remaining: &mut usize,
) -> Option<(&'static str, Comparison)> {
    if source.len() > MAX_URL_BYTES
        || target.len() > MAX_URL_BYTES
        || !has_http_prefix(source)
        || !has_http_prefix(target)
    {
        return None;
    }
    // Skip URL parsing entirely when there is no query or its fixed prefix changed.
    let (prefix, _) = source.split_once(['?', '#'])?;
    if source.as_bytes().get(prefix.len()) != Some(&b'?')
        || !target
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('?'))
    {
        return None;
    }
    let mut source = Document::parse_text(source).ok()?;
    let mut target = Document::parse_text(target).ok()?;
    if source.parts.is_empty() || !source.same_structure(&target) {
        return None;
    }
    let result = match remaining.checked_sub(1 + source.parts.len()) {
        Some(budget) => {
            *remaining = budget;
            compare_members(
                &mut source.logical,
                &mut target.logical,
                time,
                metadata,
                clocks,
            )
            .unwrap_or_else(|_| mismatch("could not select URL query value contracts"))
        }
        None => mismatch("contract comparison limit exceeded"),
    };
    Some(("url.query", result))
}

fn compare_members(
    source: &mut Value,
    target: &mut Value,
    time: &TimePolicy,
    metadata: &dyn RuleMetadata,
    clocks: AnchorClocks,
) -> Result<Comparison> {
    // The query view retains text unless the shared time policy recognizes
    // an epoch. Its window is anchored to the original Source observation.
    let mut candidates = source.clone();
    for (name, value) in candidates.as_object_mut().expect("query object") {
        if *value != target[name]
            && let Some(number) = decimal(value)
        {
            *value = number;
        }
    }
    let empty = BTreeMap::new();
    let selected = FieldPlan::new(&empty, time, metadata.policies())
        .selected_fields_with_clocks(&candidates, clocks)?;
    for field in &selected {
        if matches!(field.contract, FieldContract::Time { format, .. } if format.is_epoch()) {
            let original = target
                .pointer_mut(&field.pointer)
                .expect("aligned query member");
            if let Some(number) = decimal(original) {
                *original = number;
            }
            *source
                .pointer_mut(&field.pointer)
                .expect("inferred query member") = candidates
                .pointer(&field.pointer)
                .expect("inferred epoch")
                .clone();
        }
    }
    let fields = selected
        .iter()
        .map(|field| Field {
            rule_id: field.rule_id,
            pointer: &field.pointer,
            contract: &field.contract,
        })
        .collect::<Vec<_>>();
    Ok(compare::compare_all(
        source,
        target,
        &fields,
        &[],
        &[],
        clocks,
        &[],
        metadata,
    ))
}

fn decimal(value: &Value) -> Option<Value> {
    let text = value.as_str()?;
    if !(1..=32).contains(&text.len())
        || !matches!(text.as_bytes().first(), Some(b'0'..=b'9' | b'-'))
    {
        return None;
    }
    text.parse::<Number>().ok().map(Value::Number)
}

fn mismatch(reason: &str) -> Comparison {
    Comparison {
        differences: vec![Difference {
            pointer: String::new(),
            reason: reason.to_owned(),
        }],
        ..Default::default()
    }
}
