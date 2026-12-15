//! Normalize optional JSON leaves on the Target comparison copy.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt::Write;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionalDifference {
    pub pointer: String,
    pub source: OptionalState,
    pub target: OptionalState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionalState {
    Missing,
    Null,
    EmptyString,
    EmptyArray,
}

pub(super) fn normalize(
    source: &Value,
    target: &mut Value,
    is_owned: impl Fn(&str) -> bool,
) -> Vec<OptionalDifference> {
    let mut normalizer = Normalizer {
        pointer: String::new(),
        is_owned,
        differences: Vec::new(),
    };
    normalizer.pair(source, target);
    normalizer.differences
}

struct Normalizer<F> {
    pointer: String,
    is_owned: F,
    differences: Vec<OptionalDifference>,
}

impl<F: Fn(&str) -> bool> Normalizer<F> {
    fn pair(&mut self, source: &Value, target: &mut Value) {
        if (self.is_owned)(&self.pointer) {
            return;
        }
        if let (Some(before), Some(after)) = (present_state(source), present_state(target))
            && before != after
        {
            self.record(before, after);
            *target = source.clone();
            return;
        }
        match (source, target) {
            (Value::Object(source), Value::Object(target)) => self.object(source, target),
            (Value::Array(source), Value::Array(target))
                if source.len() == target.len()
                    && !traffic_contract::compare::array_permuted(source, target) =>
            {
                let base = self.pointer.len();
                for (index, (source, target)) in source.iter().zip(target).enumerate() {
                    if !may_normalize(source, target) {
                        continue;
                    }
                    write!(&mut self.pointer, "/{index}").expect("writing to String cannot fail");
                    self.pair(source, target);
                    self.pointer.truncate(base);
                }
            }
            _ => {}
        }
    }

    fn object(
        &mut self,
        source: &serde_json::Map<String, Value>,
        target: &mut serde_json::Map<String, Value>,
    ) {
        let base = self.pointer.len();
        for (key, source) in source {
            if let Some(target) = target.get_mut(key) {
                if let Some((before, after)) = collection_transition(source, target) {
                    self.push_key(key);
                    if !(self.is_owned)(&self.pointer) {
                        self.record(before, after);
                        *target = source.clone();
                    }
                    self.pointer.truncate(base);
                    continue;
                }
                if !may_normalize(source, target) {
                    continue;
                }
                self.push_key(key);
                self.pair(source, target);
                self.pointer.truncate(base);
            } else if let Some(before) = member_state(source) {
                self.push_key(key);
                if !(self.is_owned)(&self.pointer) {
                    self.record(before, OptionalState::Missing);
                    target.insert(key.clone(), source.clone());
                }
                self.pointer.truncate(base);
            }
        }
        target.retain(|key, target| {
            if source.contains_key(key) {
                return true;
            }
            let Some(after) = member_state(target) else {
                return true;
            };
            self.push_key(key);
            let owned = (self.is_owned)(&self.pointer);
            if !owned {
                self.record(OptionalState::Missing, after);
            }
            self.pointer.truncate(base);
            owned
        });
    }

    fn push_key(&mut self, key: &str) {
        self.pointer.push('/');
        self.pointer.push_str(&traffic_value::path::escape(key));
    }

    fn record(&mut self, source: OptionalState, target: OptionalState) {
        self.differences.push(OptionalDifference {
            pointer: self.pointer.clone(),
            source,
            target,
        });
    }
}

fn may_normalize(source: &Value, target: &Value) -> bool {
    match (source, target) {
        (Value::Object(_), Value::Object(_)) => true,
        (Value::Array(source), Value::Array(target)) => source.len() == target.len(),
        _ => matches!(
            (present_state(source), present_state(target)),
            (Some(before), Some(after)) if before != after
        ),
    }
}

// An absent collection can be rendered as [] only on an object member.
// Array elements and the top-level payload retain their original shape.
fn collection_transition(source: &Value, target: &Value) -> Option<(OptionalState, OptionalState)> {
    use OptionalState::{EmptyArray, Null};
    match (source, target) {
        (Value::Null, Value::Array(items)) if items.is_empty() => Some((Null, EmptyArray)),
        (Value::Array(items), Value::Null) if items.is_empty() => Some((EmptyArray, Null)),
        _ => None,
    }
}

fn member_state(value: &Value) -> Option<OptionalState> {
    match value {
        Value::Array(items) if items.is_empty() => Some(OptionalState::EmptyArray),
        _ => present_state(value),
    }
}

fn present_state(value: &Value) -> Option<OptionalState> {
    match value {
        Value::Null => Some(OptionalState::Null),
        Value::String(text) if text.is_empty() => Some(OptionalState::EmptyString),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
