//! Compare completed managed HTTP bodies with no authored rules or value
//! bindings. A difference here is a failed assertion with no delivery effect.
use super::{ResponseAssertionRuntime, json_optional};
use anyhow::{Result, ensure};
use serde_json::Value;
use std::fmt::Write;
use traffic_contract::compare::{MAX_VALUE_NODES, array_permuted};
use traffic_session_findings::{BodyChange, Finding, OptionalDifference, OptionalState};

const MAX_LOCATIONS: usize = 64;
const MAX_POINTER_BYTES: usize = 2048;

impl ResponseAssertionRuntime {
    /// Called only after the HTTP head has been verified. Return None when
    /// the full assertion needs to evaluate the carrier or policy.
    pub fn verify_session_json(
        &self,
        method: &str,
        uri: &str,
        source: &[u8],
        target: &[u8],
    ) -> Option<Result<Vec<Finding>>> {
        let compiled = self.policy.compiled.as_ref()?;
        let plan = compiled.global_json.as_ref()?;
        if !plan.opaque_response_values()
            || !plan.fields.is_empty()
            || plan.infers_positional_identities()
            || !container(source)
        {
            return None;
        }
        // An explicit codec for another API must not suppress independent
        // findings. A potentially matching condition still needs full evaluation.
        let mut path = None;
        if compiled.native.iter().any(|rule| {
            rule.rule.effect.is_response_body()
                && rule
                    .rule
                    .selector
                    .matches_route(method, path.get_or_insert_with(|| super::uri_path(uri)))
        }) {
            return None;
        }
        if source == target {
            return Some(Ok(Vec::new()));
        }
        let comparison =
            crate::value_contract::global::plain_session_json(source, target, plan, true);
        if comparison
            .as_ref()
            .is_some_and(|c| c.differences.is_empty())
        {
            return Some(Ok(Vec::new()));
        }

        // The streaming comparison can stop before reading the Target suffix.
        // Only fully decoded JSON may produce deferred findings. Keep a
        // conclusive wire failure if the rest of the document is invalid.
        match inspect(source, target) {
            Ok(Some(locations)) if !locations.is_empty() => Some(Ok(locations)),
            Err(error) => Some(Err(error)),
            _ => {
                let first = comparison?.differences.into_iter().next()?;
                let diff = super::unified::contract_difference(first);
                Some(Err(
                    super::ResponseBlocker::from_differences(&[diff])?.into()
                ))
            }
        }
    }
}

fn container(bytes: &[u8]) -> bool {
    matches!(
        bytes.iter().find(|b| !b.is_ascii_whitespace()),
        Some(b'{' | b'[')
    )
}

fn inspect(source: &[u8], target: &[u8]) -> Result<Option<Vec<Finding>>> {
    if !container(target) {
        return Ok(None);
    }
    let Some(source) = crate::json_value::parse_with_node_limit(source, MAX_VALUE_NODES)? else {
        return Ok(None);
    };
    let Some(target) = crate::json_value::parse_with_node_limit(target, MAX_VALUE_NODES)? else {
        return Ok(None);
    };
    let mut locations = Locations::default();
    locations.compare(&source, &target);
    ensure!(
        !locations.rows.is_empty() || source == target,
        "unclassified JSON difference"
    );
    Ok(Some(locations.rows))
}

#[derive(Default)]
struct Locations<'a> {
    path: Vec<Segment<'a>>,
    rows: Vec<Finding>,
}

enum Segment<'a> {
    Member(&'a str),
    Index(usize),
}

impl<'a> Locations<'a> {
    fn compare(&mut self, source: &'a Value, target: &'a Value) {
        if let (Some(before), Some(after)) = (
            json_optional::present_state(source),
            json_optional::present_state(target),
        ) && before != after
        {
            self.optional(before, after);
            return;
        }
        match (source, target) {
            (Value::Object(source), Value::Object(target)) => {
                for (key, before) in source {
                    if self.full() {
                        return;
                    }
                    self.path.push(Segment::Member(key));
                    if let Some(after) = target.get(key) {
                        if let Some((prev, next)) =
                            json_optional::collection_transition(before, after)
                        {
                            self.optional(prev, next);
                        } else {
                            self.compare(before, after);
                        }
                    } else if let Some(state) = json_optional::member_state(before) {
                        self.optional(state, OptionalState::Missing);
                    } else {
                        self.body(BodyChange::Missing);
                    }
                    self.path.pop();
                }
                for (key, after) in target {
                    if self.full() {
                        return;
                    }
                    if source.contains_key(key) {
                        continue;
                    }
                    self.path.push(Segment::Member(key));
                    if let Some(state) = json_optional::member_state(after) {
                        self.optional(OptionalState::Missing, state);
                    } else {
                        self.body(BodyChange::Unexpected);
                    }
                    self.path.pop();
                }
            }
            (Value::Array(source), Value::Array(target)) => {
                // A shift or permutation invalidates index-by-index diagnosis.
                if source.len() != target.len() {
                    self.body(BodyChange::ArrayLength);
                } else if array_permuted(source, target) {
                    self.body(BodyChange::ArrayOrder);
                } else {
                    for (index, (before, after)) in source.iter().zip(target).enumerate() {
                        if self.full() {
                            return;
                        }
                        self.path.push(Segment::Index(index));
                        self.compare(before, after);
                        self.path.pop();
                    }
                }
            }
            _ if std::mem::discriminant(source) != std::mem::discriminant(target) => {
                self.body(BodyChange::Type);
            }
            _ if source != target => self.body(BodyChange::Value),
            _ => {}
        }
    }

    fn full(&self) -> bool {
        self.rows.len() > MAX_LOCATIONS
    }

    fn optional(&mut self, source: OptionalState, target: OptionalState) {
        self.record(|pointer| {
            Finding::ResponseOptional(OptionalDifference {
                pointer,
                source,
                target,
            })
        });
    }

    fn body(&mut self, change: BodyChange) {
        self.record(|pointer| Finding::ResponseBody { pointer, change });
    }

    fn record(&mut self, build: impl FnOnce(String) -> Finding) {
        let row = if self.rows.len() == MAX_LOCATIONS {
            Finding::ResponseLimit
        } else {
            self.pointer().map_or(Finding::LocationOmitted, build)
        };
        self.rows.push(row);
    }

    // Construct pointers only at failed leaves. Large object keys must not
    // turn a small response budget into many copies of an unbounded prefix.
    fn pointer(&self) -> Option<String> {
        let mut text = String::new();
        for segment in &self.path {
            match segment {
                Segment::Index(index) => write!(text, "/{index}").ok()?,
                Segment::Member(key) => {
                    if text.len() + key.len() >= MAX_POINTER_BYTES {
                        return None;
                    }
                    text.push('/');
                    text.push_str(&traffic_value::path::escape(key));
                }
            }
            if text.len() > MAX_POINTER_BYTES {
                return None;
            }
        }
        Some(text)
    }
}

#[cfg(test)]
mod tests;
