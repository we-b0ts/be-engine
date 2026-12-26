//! Prepare managed ownership and cache plans from sealed observations.
use crate::replay_cache::plan::{CachePlan, Plan};
use anyhow::{Result, ensure};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::Path,
};
use traffic_model::observation::{RequestScope, task::NamedTask};
use uuid::Uuid;
#[derive(Debug, Default)]
pub(crate) struct Plans {
    pub(crate) cache: Plan,
    pub(crate) tasks: Vec<NamedTask>,
    pub(crate) parents: HashMap<(RequestScope, Uuid), Uuid>,
    pub(crate) declared_process_tasks: BTreeSet<Uuid>,
    pub(crate) cases_by_task: HashMap<Uuid, HashSet<Uuid>>,
}

pub(crate) fn load(recording_root: &Path, corrected_tasks: &BTreeSet<Uuid>) -> Result<Plans> {
    let mut cache = CachePlan::default();
    let mut tasks = Vec::new();
    let mut parents = HashMap::new();
    let mut declared_process_tasks = BTreeSet::new();
    let mut cases_by_task = HashMap::<_, HashSet<_>>::new();
    traffic_recording_store::observations::visit_activity(
        recording_root,
        !corrected_tasks.is_empty(),
        |row| {
            let start = row.event.is_task_start();
            if corrected_tasks.contains(&row.event.context.task_id) {
                let task_id = row.event.context.task_id;
                match row.event.context.scope {
                    RequestScope::Process if start => {
                        declared_process_tasks.insert(task_id);
                    }
                    RequestScope::Case { case_id } => {
                        cases_by_task.entry(task_id).or_default().insert(case_id);
                    }
                    RequestScope::Process => {}
                }
            }
            if start
                && row.event.task_path.is_none()
                && let Some(parent) = row.event.parent_task_id
            {
                let ctx = row.event.context;
                ensure!(
                    parents
                        .insert((ctx.scope, ctx.task_id), parent)
                        .is_none_or(|existing| existing == parent),
                    "conflicting Source task parents"
                );
            }
            if let Some(path) = row.event.task_path {
                let task = NamedTask {
                    scope: row.event.context.scope,
                    task_id: row.event.context.task_id,
                    path,
                };
                tasks.push(task);
            }
            if let Some(event) = row.event.local_cache {
                cache.push(row.sequence, row.event.context.scope, event)?;
            }
            Ok(())
        },
    )?;
    Ok(Plans {
        cache: cache.plan,
        tasks,
        parents,
        declared_process_tasks,
        cases_by_task,
    })
}
