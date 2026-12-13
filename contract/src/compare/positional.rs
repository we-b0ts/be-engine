//! Positional comparison applies to the scalar remainder of an ordered value.
use std::borrow::Cow;
use std::collections::HashMap;

use traffic_value::Value as LogicalValue;

use super::{Comparator, Decisions, Difference, LeafContext, Node, Paths, difference, native};

const RULE_ID: &str = "builtin.identity";

pub(super) fn observe_declared_identity(
    context: LeafContext<'_>,
    decisions: &mut Decisions,
) -> Result<(), Difference> {
    let pointer = context.source_pointer;
    let invalid = || difference(pointer, "opaque identity requires aligned scalar values");
    if pointer != context.target_pointer {
        return Err(invalid());
    }
    let before = serde::Deserialize::deserialize(context.source).map_err(|_| invalid())?;
    let after = serde::Deserialize::deserialize(context.target).map_err(|_| invalid())?;
    if !decisions
        .positional_identities
        .observe(pointer, &before, &after)
    {
        return Err(invalid());
    }
    if before != after {
        decisions.inferences.record(RULE_ID, pointer);
    }
    Ok(())
}

impl Comparator<'_> {
    pub(super) fn unselected_scalar(
        &mut self,
        source: Node<'_>,
        target: Node<'_>,
        paths: &Paths,
        decisions: &mut Decisions,
    ) -> Option<Result<(), Difference>> {
        if !scalar(source) && !scalar(target) {
            return None;
        }
        let (pointer, target_pointer) = paths.pair();
        let equal = self.equal_values(source, target);
        let source_text = source
            .logical
            .map_or_else(|| source.projected.as_str(), LogicalValue::as_str);
        let target_text = target
            .logical
            .map_or_else(|| target.projected.as_str(), LogicalValue::as_str);
        if let Some(ids) = self.references
            && let Some((before, after)) = source_text.zip(target_text)
            && let Some(valid) = ids.suffix_match(before, after)
        {
            return Some(if valid {
                Ok(())
            } else {
                Err(difference(pointer, "conflicting identity suffix"))
            });
        }
        if !equal
            && self.rule_metadata.preserves_empty_string_presence()
            && (source_text == Some("") || target_text == Some(""))
        {
            return Some(Err(difference(pointer, "empty string presence changed")));
        }
        if !equal
            && let Some((source, target)) = source_text.zip(target_text)
            && let Some((rule_id, observed)) =
                self.rule_metadata
                    .compare_unselected_text(source, target, self.clocks)
        {
            return Some(
                native::observe(rule_id, pointer, observed, decisions).map(|()| {
                    decisions.inferences.record(rule_id, pointer);
                    decisions.evaluated.insert(rule_id.into());
                }),
            );
        }
        let protected = |text| {
            self.rule_metadata
                .requires_unselected_text_authentication(text)
        };
        if self.rule_metadata.infers_positional_identities()
            && pointer == target_pointer
            && !pointer.contains('\0')
            && scalar(source)
            && scalar(target)
            && !source_text.is_some_and(protected)
            && (equal || !target_text.is_some_and(protected))
        {
            if !equal
                && let Some((source, target)) = source_text.zip(target_text)
                && let Some((format, comparison)) =
                    self.rule_metadata.compare_unselected_text_members(
                        source,
                        target,
                        self.clocks,
                        &mut self.remaining,
                    )
            {
                return Some(native::merge_text_members(
                    pointer, format, comparison, decisions,
                ));
            }
            if let (Some(source), Some(target)) = (logical(source), logical(target))
                && decisions
                    .positional_identities
                    .observe(pointer, &source, &target)
            {
                if !equal {
                    decisions.inferences.record(RULE_ID, pointer);
                    decisions.evaluated.insert(RULE_ID.into());
                }
                return Some(Ok(()));
            }
        }
        let equal = equal
            && (self.logical_roots.is_some()
                || super::same_type(source.projected, target.projected));
        Some(if equal {
            Ok(())
        } else {
            Err(difference(pointer, "unselected value or type changed"))
        })
    }
}

/// An exact permutation is evidence of an order change, even on the first
/// observation of every scalar position in the array.
pub fn array_permuted(source: &[serde_json::Value], target: &[serde_json::Value]) -> bool {
    if source.len() != target.len() || std::ptr::eq(source, target) {
        return false;
    }
    let Some(first) = source.iter().zip(target).position(|(a, b)| a != b) else {
        return false;
    };
    if !target[first + 1..].contains(&source[first]) {
        return false;
    }
    let mut counts = HashMap::new();
    for value in &source[first..] {
        *counts.entry(value.to_string()).or_insert(0usize) += 1;
    }
    target[first..].iter().all(|value| {
        let Some(count) = counts.get_mut(&value.to_string()) else {
            return false;
        };
        if *count == 0 {
            return false;
        }
        *count -= 1;
        true
    })
}

fn scalar(node: Node<'_>) -> bool {
    match node.logical {
        Some(value) => !matches!(value, LogicalValue::Object(_) | LogicalValue::Array(_)),
        None => !node.projected.is_object() && !node.projected.is_array(),
    }
}

fn logical(node: Node<'_>) -> Option<Cow<'_, LogicalValue>> {
    node.logical.map(Cow::Borrowed).or_else(|| {
        serde::Deserialize::deserialize(node.projected)
            .ok()
            .map(Cow::Owned)
    })
}

#[cfg(test)]
mod tests;
