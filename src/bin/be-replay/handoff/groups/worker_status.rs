//! Coordinator-facing work for reserved implementer assignments.
use std::{collections::BTreeSet, path::Path};

use chrono::Utc;
use serde::Serialize;
use serde_json::{Value, json};
use traffic_e2e::repository::implementer_worktree;

use super::{Assignment, Group, Groups, WorkItem};

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum WorkerStatus {
    DispatchRequired,
    CheckRequired,
    Running,
    WaitingForEngine,
}

impl Groups {
    fn worker_states<'a>(
        &'a self,
        pending_policy: &'a BTreeSet<u64>,
    ) -> impl Iterator<Item = (&'a String, &'a Group, &'a Assignment, WorkerStatus)> {
        let now = Utc::now();
        self.work.iter().filter_map(move |(name, group)| {
            let assignment = group.assignment.as_ref()?;
            let has_target_work = group.items.iter().any(|item| {
                !item.apis.is_empty()
                    || item.sequences.iter().any(|seq| {
                        pending_policy.contains(seq)
                            || self
                                .gap_for_sequence(*seq)
                                .is_none_or(|gap| &gap.group != name)
                    })
            });
            let status = if !has_target_work {
                WorkerStatus::WaitingForEngine
            } else if assignment.agent_handle.is_none() {
                WorkerStatus::DispatchRequired
            } else if assignment.needs_worker_status(now) {
                WorkerStatus::CheckRequired
            } else {
                WorkerStatus::Running
            };
            Some((name, group, assignment, status))
        })
    }

    pub(in crate::handoff) fn worker_action_counts(
        &self,
        pending_policy: &BTreeSet<u64>,
    ) -> (usize, usize) {
        let (mut dispatch, mut check) = (0, 0);
        for (_, _, _, status) in self.worker_states(pending_policy) {
            match status {
                WorkerStatus::DispatchRequired => dispatch += 1,
                WorkerStatus::CheckRequired => check += 1,
                WorkerStatus::Running | WorkerStatus::WaitingForEngine => {}
            }
        }
        (dispatch, check)
    }

    pub(in crate::handoff) fn assignments(&self, pending_policy: &BTreeSet<u64>) -> Value {
        json!(
            self.worker_states(pending_policy)
                .map(|(group, work, assignment, status)| {
                    let slot = assignment.slot;
                    let mut row = json!({
                        "group": group, "name": format!("api-implementer-{slot}"),
                        "worktree": implementer_worktree(Path::new(""), slot),
                        "assignment_id": assignment.id.simple().to_string(),
                        "base_commit": work.base_commit,
                        "items": work.items.iter().map(WorkItem::handoff).collect::<Vec<_>>(),
                        "worker_status": status,
                    });
                    if let Some(handle) = &assignment.agent_handle {
                        row["agent_handle"] = json!(handle);
                    }
                    row
                })
                .collect::<Vec<_>>()
        )
    }
}
