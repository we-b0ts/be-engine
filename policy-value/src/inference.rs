//! Bounded Source selection using registered policy-owned inference.
use std::fmt::Write;

use anyhow::{Result, ensure};
use traffic_contract::{compare::MAX_VALUE_NODES, rule::FieldContract};
use traffic_policy::{PolicyInference, PolicyRegistry};
use traffic_value::{Value, path};

const MAX_DEPTH: usize = 128;
const MAX_FIELDS: usize = 32_768;

pub struct InferredField {
    pub pointer: String,
    pub rule_id: &'static str,
    pub contract: FieldContract,
}

pub fn contract(inferred: PolicyInference) -> Result<FieldContract> {
    let Some(declaration) = inferred.declaration else {
        return Ok(FieldContract::Policy(inferred.definition));
    };
    let contract: FieldContract = serde_json::from_value(serde_json::to_value(declaration)?)?;
    ensure!(
        contract.registered_definition(true).as_ref() == Some(&inferred.definition),
        "inferred declaration differs from its registered policy definition"
    );
    Ok(contract)
}

pub fn fields(
    registry: &PolicyRegistry,
    source: &Value,
    facts: &Value,
) -> Result<Vec<InferredField>> {
    fields_excluding(registry, source, facts, |_| false)
}

pub fn fields_excluding(
    registry: &PolicyRegistry,
    source: &Value,
    facts: &Value,
    excludes: impl Fn(&str) -> bool,
) -> Result<Vec<InferredField>> {
    select(source, |value| registry.infer(value, facts), excludes)
}

fn select(
    source: &Value,
    infer: impl Fn(&Value) -> Result<Option<PolicyInference>>,
    excludes: impl Fn(&str) -> bool,
) -> Result<Vec<InferredField>> {
    let mut visit = InferenceWalk {
        infer,
        excludes,
        remaining: MAX_VALUE_NODES,
        output: Vec::new(),
    };
    let complete = visit.value(source, &mut String::new(), 0)?;
    ensure!(
        complete || visit.output.is_empty(),
        "policy inference exceeds its bounded Source inventory"
    );
    Ok(visit.output)
}

struct InferenceWalk<I, E> {
    infer: I,
    excludes: E,
    remaining: usize,
    output: Vec<InferredField>,
}

impl<I, E> InferenceWalk<I, E>
where
    I: Fn(&Value) -> Result<Option<PolicyInference>>,
    E: Fn(&str) -> bool,
{
    fn value(&mut self, source: &Value, pointer: &mut String, depth: usize) -> Result<bool> {
        if (self.excludes)(pointer) {
            return Ok(true);
        }
        if depth > MAX_DEPTH || self.remaining == 0 {
            return Ok(false);
        }
        self.remaining -= 1;
        let inferred = (self.infer)(source)?;
        if let Some(inferred) = inferred {
            ensure!(
                self.output.len() < MAX_FIELDS,
                "inferred value-field inventory exceeds its bound"
            );
            let rule_id = inferred.rule_id;
            self.output.push(InferredField {
                pointer: pointer.clone(),
                rule_id,
                contract: contract(inferred)?,
            });
            return Ok(true);
        }
        let prefix_len = pointer.len();
        match source {
            Value::Object(values) => {
                for (key, value) in values {
                    if key == "\0protobuf" {
                        continue;
                    }
                    path::push_segment(pointer, key);
                    let complete = self.value(value, pointer, depth + 1)?;
                    pointer.truncate(prefix_len);
                    if !complete {
                        return Ok(false);
                    }
                }
            }
            Value::Array(values) => {
                for (index, value) in values.iter().enumerate() {
                    write!(pointer, "/{index}").expect("writing to a String cannot fail");
                    let complete = self.value(value, pointer, depth + 1)?;
                    pointer.truncate(prefix_len);
                    if !complete {
                        return Ok(false);
                    }
                }
            }
            _ => (),
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inferred_pointers_preserve_escaped_keys_and_sibling_paths() {
        let source: Value = serde_json::from_str(
            r#"{"a/~":[{"time":"2026-01-01"},"2026-01-02"],"z":"2026-01-03"}"#,
        )
        .unwrap();
        let selected = fields(traffic_extensions::policies(), &source, &Value::Null).unwrap();
        let pointers = selected
            .iter()
            .map(|field| field.pointer.as_str())
            .collect::<Vec<_>>();
        assert_eq!(pointers, ["/a~1~0/0/time", "/a~1~0/1", "/z"]);
    }

    #[test]
    fn inference_checks_values_past_the_old_node_limit() {
        let mut documents = vec![Value::Null; 38_239];
        documents.push(serde_json::from_str(r#""2026-01-02""#).unwrap());
        let source = Value::Array(documents);
        let fields = fields(traffic_extensions::policies(), &source, &Value::Null).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].pointer, "/38239");
    }
}
