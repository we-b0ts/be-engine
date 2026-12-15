//! Bind Source and Target tasks before the Target starts dependency I/O.

use std::collections::HashMap;

use anyhow::{Result, ensure};
use traffic_model::observation::{RequestScope, task::NamedTask};
use uuid::Uuid;

use super::super::{ReplayProtocolSet, RuntimeState};

#[derive(Debug, Default)]
pub(in crate::replay) struct TaskPaths {
    by_scope: HashMap<RequestScope, HashMap<String, Uuid>>,
}

impl TaskPaths {
    pub(super) fn new(tasks: &[NamedTask]) -> Self {
        let mut by_scope = HashMap::<_, HashMap<_, _>>::new();
        for task in tasks {
            by_scope
                .entry(task.scope)
                .or_default()
                .insert(task.path.clone(), task.task_id);
        }
        Self { by_scope }
    }

    fn source_id(&self, task: &NamedTask) -> Option<Uuid> {
        self.by_scope.get(&task.scope)?.get(&task.path).copied()
    }
}

pub(in crate::replay) fn register<P: ReplayProtocolSet>(
    state: &mut RuntimeState<P>,
    task: &NamedTask,
) -> Result<()> {
    task.validate()?;
    let Some(session) = &mut state.session_events else {
        return Ok(());
    };
    ensure!(
        !state.target_session_stopped && state.finalized_at.is_none(),
        "Replay task registration requires a live Target"
    );
    let Some(source) = session.task_paths.source_id(task) else {
        // Old Source tasks with no path or correction retain their scope-only
        // matching. Protected tasks still require their own binding.
        return Ok(());
    };
    if let Err(error) = state
        .native
        .core
        .bind_task(task.scope, task.task_id, source)
    {
        let reason = format!("Replay task {} could not bind: {error:#}", task.path);
        session.fail(None, None, &reason);
        anyhow::bail!(reason);
    }
    session.generated.bind(task.scope, task.task_id, source);
    tracing::debug!(scope = ?task.scope, path = %task.path, source_task_id = %source, target_task_id = %task.task_id, "bound Replay task");
    Ok(())
}
