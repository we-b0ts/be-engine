//! Compare complete strings and reuse the identities in their named spans.

use anyhow::{Context, Result, ensure};
use regex_automata::Span;
use serde_json::{Map, Value};
use traffic_contract::{
    compare::{LeafContext, LeafObservations},
    identity::IdentityPair,
};

use super::FormatHost;
use crate::fields::{IdentityPattern, MatchedFormatField};

pub struct Document<'a> {
    format: &'a IdentityPattern,
    source: &'a str,
    captures: Vec<(&'a str, Span)>,
    pub logical: Value,
}

impl<'a> Document<'a> {
    pub fn select(value: &'a Value, patterns: &'a [IdentityPattern]) -> Result<Option<Self>> {
        let Some(source) = value.as_str() else {
            return Ok(None);
        };
        Ok(
            IdentityPattern::select(patterns, source)?.map(|(format, captures)| Self {
                format,
                source,
                logical: Value::Object(logical(source, &captures)),
                captures,
            }),
        )
    }

    pub fn whole(&self) -> &str {
        self.source
    }

    fn validate_target(&self, target: &str) -> Result<Value> {
        let captures = self
            .format
            .captures(target)?
            .context("Target does not match the selected identity expression")?;
        let target = logical(target, &captures);
        let source = self.logical.as_object().expect("captured identity object");
        ensure!(
            source.len() == target.len() && source.keys().all(|key| target.contains_key(key)),
            "Target identity capture set changed"
        );
        Ok(Value::Object(target))
    }

    pub fn identity_pairs(&self, target: &str) -> Result<Vec<IdentityPair>> {
        let captures = self.validate_target(target)?;
        let capture_pairs = self.captures.iter().map(|(name, _)| {
            pair(
                self.logical[name].as_str().expect("Source capture"),
                captures[name].as_str().expect("Target capture"),
            )
        });
        std::iter::once(pair(self.source, target))
            .chain(capture_pairs)
            .collect()
    }

    pub fn rebuild(&self, logical: &Value) -> Result<String> {
        let values = logical
            .as_object()
            .context("identity captures require an object")?;
        ensure!(
            values.len() == self.captures.len(),
            "identity capture set changed"
        );
        let mut rebuilt = String::with_capacity(self.source.len());
        let mut offset = 0;
        for (name, span) in &self.captures {
            let value = values
                .get(*name)
                .and_then(Value::as_str)
                .context("identity capture must remain a string")?;
            rebuilt.push_str(&self.source[offset..span.start]);
            rebuilt.push_str(value);
            offset = span.end;
        }
        rebuilt.push_str(&self.source[offset..]);
        ensure!(
            self.validate_target(&rebuilt)? == *logical,
            "rebuilt identity changes the capture boundaries"
        );
        Ok(rebuilt)
    }
}

fn logical(value: &str, captures: &[(&str, Span)]) -> Map<String, Value> {
    captures
        .iter()
        .map(|(name, span)| ((*name).into(), Value::String(value[span.range()].into())))
        .collect()
}

fn pair(source: &str, target: &str) -> Result<IdentityPair> {
    Ok(IdentityPair {
        position: None,
        source: serde_json::to_string(source)?,
        target: serde_json::to_string(target)?,
    })
}

pub fn selected<'a>(
    plan: &'a dyn FormatHost,
    source: &'a Value,
) -> Result<Vec<(String, Document<'a>)>> {
    let mut selected = Vec::new();
    for (pattern, field) in plan.fields() {
        let patterns = field.identity_patterns();
        if patterns.is_empty() {
            continue;
        }
        for pointer in plan.select_paths(pattern, source)? {
            let value = source
                .pointer(&pointer)
                .context("identity field disappeared")?;
            if let Some(document) = Document::select(value, patterns)? {
                selected.push((pointer, document));
            }
        }
    }
    Ok(selected)
}

pub fn selected_at_matches<'a>(
    plan: &'a dyn FormatHost,
    source: &'a Value,
    matched: &[MatchedFormatField],
) -> Result<Vec<(String, Document<'a>)>> {
    let mut selected = Vec::new();
    for field in matched {
        let patterns = plan.fields()[&field.pattern].identity_patterns();
        if patterns.is_empty() {
            continue;
        }
        let value = source
            .pointer(&field.pointer)
            .context("identity field disappeared")?;
        if let Some(document) = Document::select(value, patterns)? {
            selected.push((field.pointer.clone(), document));
        }
    }
    Ok(selected)
}

pub fn compare(
    context: LeafContext<'_>,
    patterns: &[IdentityPattern],
) -> Result<LeafObservations, String> {
    let compare = || -> Result<LeafObservations> {
        let Some(source) = Document::select(context.source, patterns)? else {
            ensure!(
                context.source == context.target,
                "unselected identity value differs"
            );
            return Ok(LeafObservations::default());
        };
        let target = context
            .target
            .as_str()
            .context("Target identity must remain a string")?;
        Ok(LeafObservations {
            identities: source.identity_pairs(target)?,
            ..Default::default()
        })
    };
    compare().map_err(|error| format!("identity expression rejected value: {error:#}"))
}

#[cfg(test)]
mod tests;
