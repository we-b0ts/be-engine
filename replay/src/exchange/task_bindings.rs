//! Protect recorded task lanes with a one-to-one live task binding.

use std::collections::{HashMap, HashSet};

use anyhow::{Result, ensure};
use traffic_model::observation::{RequestObservation, RequestScope};
use uuid::Uuid;

type Task = (RequestScope, Uuid);

#[derive(Default)]
pub(super) struct TaskBindings {
    protected: HashSet<Task>,
    inherited: HashMap<Task, Uuid>,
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
        let key = (observation.scope, observation.task_id);
        if self.protected.contains(&key) {
            Some(observation.task_id)
        } else {
            self.inherited.get(&key).copied()
        }
    }
}

impl<R: crate::rules::RuleRuntime> super::ExchangeInventory<R> {
    pub fn protect_task(&mut self, scope: RequestScope, source: Uuid) {
        self.tasks.protect(scope, source);
    }

    pub fn inherit_task(&mut self, scope: RequestScope, child: Uuid, owner: Uuid) -> Result<()> {
        ensure!(
            self.tasks.protected.contains(&(scope, owner))
                && !self.tasks.protected.contains(&(scope, child)),
            "invalid inherited Source task owner"
        );
        ensure!(
            self.tasks.inherited.insert((scope, child), owner).is_none(),
            "duplicate inherited task"
        );
        Ok(())
    }

    pub fn bind_task(&mut self, scope: RequestScope, target: Uuid, source: Uuid) -> Result<()> {
        self.tasks.bind(scope, target, source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inherited_tasks_keep_one_to_one_named_worker_bindings() -> Result<()> {
        let mut tasks = TaskBindings::default();
        let [root, child, other, target] = [1, 2, 3, 4].map(Uuid::from_u128);
        let scope = RequestScope::Process;
        tasks.protect(scope, root);
        tasks.protect(scope, other);
        tasks.inherited.insert((scope, child), root);
        tasks.bind(scope, target, root)?;
        let observation = |task_id| RequestObservation {
            task_id,
            scope,
            operation_id: Uuid::from_u128(6),
        };
        let target_task = tasks.target_task(Some(&observation(target)));
        assert_eq!(target_task, Some(root));
        assert_eq!(tasks.source_task(Some(&observation(child))), target_task);
        assert_ne!(tasks.source_task(Some(&observation(other))), target_task);
        assert!(tasks.bind(scope, target, other).is_err());
        Ok(())
    }
}
