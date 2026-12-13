//! Protect recorded task lanes with a one-to-one live task binding.

use std::collections::{HashMap, HashSet};

use anyhow::{Result, ensure};
use traffic_model::observation::{RequestObservation, RequestScope};
use uuid::Uuid;

type Task = (RequestScope, Uuid);

#[derive(Default)]
pub(super) struct TaskBindings {
    protected: HashSet<Task>,
    target_to_source: HashMap<Task, Uuid>,
    source_to_target: HashMap<Task, Uuid>,
}

impl TaskBindings {
    pub(super) fn protect(&mut self, scope: RequestScope, source: Uuid) {
        self.protected.insert((scope, source));
    }

    pub(super) fn bind(&mut self, scope: RequestScope, target: Uuid, source: Uuid) -> Result<()> {
        let source_key = (scope, source);
        let target_key = (scope, target);
        ensure!(
            self.protected.contains(&source_key),
            "Source task path is not registered"
        );
        ensure!(
            self.target_to_source
                .get(&target_key)
                .is_none_or(|&prior| prior == source)
                && self
                    .source_to_target
                    .get(&source_key)
                    .is_none_or(|&prior| prior == target),
            "Replay task registration conflicts with an existing task binding"
        );
        self.target_to_source.insert(target_key, source);
        self.source_to_target.insert(source_key, target);
        Ok(())
    }

    pub(super) fn target_task(&self, observation: Option<&RequestObservation>) -> Option<Uuid> {
        if self.target_to_source.is_empty() {
            return None;
        }
        let observation = observation?;
        self.target_to_source
            .get(&(observation.scope, observation.task_id))
            .copied()
    }

    pub(super) fn source_task(&self, observation: Option<&RequestObservation>) -> Option<Uuid> {
        if self.protected.is_empty() {
            return None;
        }
        let observation = observation?;
        self.protected
            .contains(&(observation.scope, observation.task_id))
            .then_some(observation.task_id)
    }
}

impl<R: crate::rules::RuleRuntime> super::ExchangeInventory<R> {
    pub fn protect_task(&mut self, scope: RequestScope, source: Uuid) {
        self.tasks.protect(scope, source);
    }

    pub fn bind_task(&mut self, scope: RequestScope, target: Uuid, source: Uuid) -> Result<()> {
        self.tasks.bind(scope, target, source)
    }
}
