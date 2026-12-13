//! Adapt legacy field declarations to registered comparison policies.
use std::borrow::Cow;

use super::*;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use traffic_policy::{Evaluation, EvaluationHost, ValuePair};

struct PolicyHost<'a, 'rules> {
    comparator: &'a mut Comparator<'rules>,
    decisions: &'a mut Decisions,
    staged: Option<Decisions>,
    identity: Option<identity::Binding>,
    observation: Option<traffic_policy::PreparedObservation>,
    pointer: &'a str,
    target_pointer: &'a str,
    projected_source: &'a Value,
    projected_target: &'a Value,
    rule_id: &'a str,
    pattern: &'a str,
    descriptor: traffic_policy::PolicyDescriptor,
    depth: usize,
    checkpoints: Vec<(u64, Decisions)>,
    generation: u64,
}

impl Comparator<'_> {
    #[allow(clippy::too_many_arguments)] // A policy preserves both locations and the enclosing transaction.
    pub(super) fn registered_policy(
        &mut self,
        definition: &traffic_policy::PolicyDefinition,
        field: &Field<'_>,
        source: Node<'_>,
        target: Node<'_>,
        pointer: &str,
        target_pointer: &str,
        decisions: &mut Decisions,
        depth: usize,
    ) -> std::result::Result<(), Difference> {
        let policy = self
            .rule_metadata
            .policies()
            .prepare_definition(definition)
            .map_err(|error| difference(pointer, &error.to_string()))?;
        let (logical_source, logical_target) = if self.logical_roots.is_some() {
            (
                source
                    .logical
                    .map(Cow::Borrowed)
                    .ok_or_else(|| difference(pointer, "logical Source value is absent"))?,
                target
                    .logical
                    .map(Cow::Borrowed)
                    .ok_or_else(|| difference(target_pointer, "logical Target value is absent"))?,
            )
        } else {
            (
                traffic_value::Value::deserialize(source.projected)
                    .map(Cow::Owned)
                    .map_err(|error| difference(pointer, &error.to_string()))?,
                traffic_value::Value::deserialize(target.projected)
                    .map(Cow::Owned)
                    .map_err(|error| difference(pointer, &error.to_string()))?,
            )
        };
        let pair = ValuePair {
            source: &logical_source,
            target: &logical_target,
            source_path: pointer,
            target_path: target_pointer,
        };
        let mut host = PolicyHost {
            comparator: self,
            decisions,
            staged: None,
            identity: None,
            observation: None,
            pointer,
            target_pointer,
            projected_source: source.projected,
            projected_target: target.projected,
            rule_id: field.rule_id,
            pattern: field.pointer,
            descriptor: policy.descriptor().clone(),
            depth,
            checkpoints: Vec::new(),
            generation: 0,
        };
        let evaluation = policy
            .evaluate(&pair, &mut host)
            .map_err(|error| difference(pointer, &error.to_string()))?;
        if !host.checkpoints.is_empty() {
            return Err(difference(
                pointer,
                "registered policy left an open checkpoint",
            ));
        }
        if evaluation.passed() {
            let decisions = host.commit();
            if field.rule_id.starts_with("builtin.") && pair.source != pair.target {
                let format = match field.contract {
                    FieldContract::Time { format, .. } => Some(format.as_str().to_owned()),
                    FieldContract::Identity { format, .. } => Some(format!("{format:?}")),
                    _ => None,
                };
                decisions
                    .inferences
                    .record_with_format(field.rule_id, pointer, format);
            }
            for (metric, count) in evaluation.counts {
                *decisions
                    .counts
                    .entry(metric)
                    .or_default()
                    .entry(field.rule_id.into())
                    .or_default() += count;
            }
            return Ok(());
        }
        let reason = evaluation
            .differences
            .first()
            .map(|difference| difference.summary.as_str())
            .unwrap_or("registered policy evaluation is incomplete");
        Err(difference(pointer, reason))
    }
}

impl<'a> PolicyHost<'a, '_> {
    // One identity binding and one observation can each stage independently.
    // Compound or speculative effects use a complete decision snapshot.
    fn stage(&mut self) -> &mut Decisions {
        let staged = self.staged.get_or_insert_with(|| self.decisions.clone());
        if let Some(binding) = self.identity.take() {
            staged.identities.commit(binding);
        }
        if let Some(observation) = self.observation.take() {
            staged.observations.commit(observation);
        }
        staged
    }

    fn commit(self) -> &'a mut Decisions {
        if let Some(staged) = self.staged {
            *self.decisions = staged;
        }
        if let Some(binding) = self.identity {
            self.decisions.identities.commit(binding);
        }
        if let Some(observation) = self.observation {
            self.decisions.observations.commit(observation);
        }
        self.decisions
    }

    fn take_checkpoint(&mut self, checkpoint: u64) -> Result<Decisions> {
        ensure!(
            self.checkpoints.last().map(|(id, _)| *id) == Some(checkpoint),
            "policy checkpoint is stale or out of order"
        );
        Ok(self
            .checkpoints
            .pop()
            .context("policy checkpoint disappeared")?
            .1)
    }
}

impl EvaluationHost for PolicyHost<'_, '_> {
    fn relate(&mut self, pair: &ValuePair<'_>) -> Result<()> {
        let source = crate::codec::project_value(pair.source)?;
        let target = if std::ptr::eq(pair.source, pair.target) {
            Cow::Borrowed(&source)
        } else {
            Cow::Owned(crate::codec::project_value(pair.target)?)
        };
        if self.identity.is_some() || self.staged.is_some() {
            self.stage()
                .identities
                .observe(&source, &target)
                .map_err(|reason| anyhow::anyhow!(reason))?;
        } else {
            self.identity = self
                .decisions
                .identities
                .preview(&source, &target)
                .map_err(|reason| anyhow::anyhow!(reason))?;
        }
        Ok(())
    }
    fn observe(&mut self, state: Box<dyn traffic_policy::ObservationState>) -> Result<()> {
        if self.staged.is_none() && self.observation.is_none() {
            self.decisions
                .observations
                .prepare(&self.descriptor, state)
                .map(|prepared| {
                    self.observation = Some(prepared);
                })
        } else {
            let descriptor = self.descriptor.clone();
            self.stage().observations.observe(&descriptor, state)
        }
    }
    fn scope(&mut self, scope: &traffic_policy::ValueScope) -> Result<traffic_policy::ScopeKey> {
        let decisions = if matches!(scope, traffic_policy::ValueScope::Entity { .. }) {
            self.stage();
            self.staged.as_mut().expect("staged scope")
        } else {
            &mut *self.decisions
        };
        scope::resolve(
            self.comparator,
            self.pattern,
            scope,
            self.pointer,
            self.target_pointer,
            decisions,
        )
        .map_err(|error| anyhow::anyhow!(error.reason))
    }
    fn permits_copy(&self, requirement: &traffic_value::Value) -> Result<bool> {
        Ok(self
            .comparator
            .time_copies
            .get(&(self.rule_id, self.pointer))
            .into_iter()
            .flatten()
            .any(|proof| {
                proof.permits_value(
                    self.rule_id,
                    self.pointer,
                    self.target_pointer,
                    self.projected_source,
                    self.projected_target,
                    requirement,
                )
            }))
    }
    fn facts(&self) -> Result<traffic_value::Value> {
        Ok(serde_json::from_value(serde_json::json!({
            "clocks":self.comparator.clocks.observations(),
            "binding":{"id":self.rule_id,"pattern":self.pattern},
            "time_precision_tolerance":self.comparator.rule_metadata.uses_time_precision_tolerance(),
        }))?)
    }
    fn has_descendant_rules(&self) -> bool {
        let depth = self.pointer.bytes().filter(|&byte| byte == b'/').count();
        self.comparator
            .fields
            .iter()
            .map(|field| field.pointer)
            .chain(self.comparator.native.iter().map(|field| field.pointer))
            .chain(self.comparator.verified.iter().map(|field| field.pointer))
            .any(|pattern| {
                pattern
                    .match_indices('/')
                    .nth(depth)
                    .is_some_and(|(end, _)| {
                        pointer_matches(&pattern[..end], self.pointer, self.comparator.source_root)
                    })
            })
    }
    fn checkpoint(&mut self) -> Result<u64> {
        self.generation = self
            .generation
            .checked_add(1)
            .context("policy checkpoint generation exhausted")?;
        let checkpoint = self.stage().clone();
        self.checkpoints.push((self.generation, checkpoint));
        Ok(self.generation)
    }
    fn rollback(&mut self, checkpoint: u64) -> Result<()> {
        self.staged = Some(self.take_checkpoint(checkpoint)?);
        Ok(())
    }
    fn accept(&mut self, checkpoint: u64) -> Result<()> {
        self.take_checkpoint(checkpoint)?;
        Ok(())
    }
    fn compare(&mut self, source_path: &str, target_path: &str) -> Result<Evaluation> {
        self.stage();
        let (logical_source, logical_target) = match self.comparator.logical_roots {
            Some((source, target)) => {
                let source = source.pointer(source_path);
                let target = target.pointer(target_path);
                ensure!(
                    source.is_some() && target.is_some(),
                    "policy child is absent from the logical documents"
                );
                (source, target)
            }
            None => (None, None),
        };
        let source_root = self.comparator.source_root;
        let target_root = self.comparator.target_root;
        let source = crate::path::json_pointer(source_root, source_path)
            .context("policy Source child disappeared")?;
        let target = crate::path::json_pointer(target_root, target_path)
            .context("policy Target child disappeared")?;
        Ok(
            match self.comparator.node(
                Node {
                    projected: source,
                    logical: logical_source,
                },
                Node {
                    projected: target,
                    logical: logical_target,
                },
                &mut Paths::new(source_path, target_path),
                self.staged.as_mut().expect("staged child comparison"),
                self.depth + 1,
            ) {
                Ok(()) => Evaluation::matched(),
                Err(error) => Evaluation::mismatch(
                    &ValuePair {
                        source: &traffic_value::Value::Null,
                        target: &traffic_value::Value::Null,
                        source_path: &error.pointer,
                        target_path,
                    },
                    "child_contract",
                    &error.reason,
                ),
            },
        )
    }
    fn budget_remaining(&self) -> bool {
        self.comparator.remaining > 0
    }
}

pub(super) fn compatible(
    left: &FieldContract,
    right: &FieldContract,
    policies: &traffic_policy::PolicyRegistry,
) -> bool {
    fn definition(contract: &FieldContract) -> Option<traffic_policy::PolicyDefinition> {
        match contract {
            FieldContract::Conditional { when, contract } if when.relative_pointer == "." => {
                definition(contract)
            }
            FieldContract::Conditional { .. } => None,
            contract => contract.registered_definition(false),
        }
    }
    let (Some(left), Some(right)) = (definition(left), definition(right)) else {
        return false;
    };
    policies.compatible(&left, &right).unwrap_or(false)
}

#[cfg(test)]
mod compatibility_tests;
