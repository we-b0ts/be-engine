//! Coordinator-facing work for reserved implementer assignments.
use std::{collections::BTreeSet, path::Path};

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use traffic_e2e::repository::implementer_worktree;
use uuid::Uuid;

use super::{Assignment, Group, Groups, WorkItem};

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum WorkerStatus {
    DispatchRequired,
    CheckRequired,
    UpdateRequired,
    Running,
    WaitingForEngine,
}

/// Assignments with actionable Target work, without their sequence inventories.
#[derive(Deserialize, Serialize)]
pub(crate) struct RunningWorkers(Vec<(String, Assignment)>);

impl RunningWorkers {
    pub(crate) fn next_action(&self) -> Option<Value> {
        Groups::select_worker(self.0.iter().map(|(group, assignment)| (group, assignment)))
    }
}

fn target_worker_status(assignment: &Assignment, now: DateTime<Utc>) -> WorkerStatus {
    if assignment.agent_handle.is_none() {
        WorkerStatus::DispatchRequired
    } else if assignment.pending_update.is_some() {
        WorkerStatus::UpdateRequired
    } else if assignment.needs_worker_status(now) {
        WorkerStatus::CheckRequired
    } else {
        WorkerStatus::Running
    }
}

impl Groups {
    fn has_target_work(&self, name: &str, group: &Group, pending: &BTreeSet<u64>) -> bool {
        group.items.iter().any(|item| {
            !item.apis.is_empty()
                || item.sequences.iter().any(|seq| {
                    pending.contains(seq)
                        || self
                            .gap_for_sequence(*seq)
                            .is_none_or(|gap| gap.group != name)
                })
        })
    }

    fn target_workers<'a>(
        &'a self,
        pending: &'a BTreeSet<u64>,
    ) -> impl Iterator<Item = (&'a String, &'a Assignment)> {
        self.work.iter().filter_map(|(name, group)| {
            let assignment = group.assignment.as_ref()?;
            self.has_target_work(name, group, pending)
                .then_some((name, assignment))
        })
    }

    pub(in crate::handoff) fn running_workers(&self, pending: &BTreeSet<u64>) -> RunningWorkers {
        RunningWorkers(
            self.target_workers(pending)
                .map(|(name, assignment)| (name.clone(), assignment.clone()))
                .collect(),
        )
    }

    fn worker_states<'a>(
        &'a self,
        pending_policy: &'a BTreeSet<u64>,
    ) -> impl Iterator<Item = (&'a String, &'a Group, &'a Assignment, WorkerStatus)> {
        let now = Utc::now();
        self.work.iter().filter_map(move |(name, group)| {
            let assignment = group.assignment.as_ref()?;
            let status = self.worker_status(name, group, assignment, pending_policy, now);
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
                WorkerStatus::CheckRequired | WorkerStatus::UpdateRequired => check += 1,
                WorkerStatus::Running | WorkerStatus::WaitingForEngine => {}
            }
        }
        (dispatch, check)
    }

    pub(in crate::handoff) fn next_worker(&self, pending: &BTreeSet<u64>) -> Option<Value> {
        Self::select_worker(self.target_workers(pending))
    }

    fn select_worker<'a>(
        assignments: impl Iterator<Item = (&'a String, &'a Assignment)>,
    ) -> Option<Value> {
        let now = Utc::now();
        let (group, assignment, status, _) = assignments
            .filter_map(|(group, assignment)| {
                let status = target_worker_status(assignment, now);
                let priority = match status {
                    WorkerStatus::DispatchRequired => 0,
                    WorkerStatus::UpdateRequired => 1,
                    WorkerStatus::CheckRequired => 2,
                    WorkerStatus::Running | WorkerStatus::WaitingForEngine => return None,
                };
                Some((group, assignment, status, priority))
            })
            .min_by_key(|row| row.3)?;
        let id = assignment.id.simple().to_string();
        let dispatch = matches!(status, WorkerStatus::DispatchRequired);
        let handle = assignment
            .agent_handle
            .as_deref()
            .unwrap_or("<agent_handle>");
        if let Some(revision) = assignment.pending_update
            && !dispatch
        {
            return Some(
                json!({"kind":"notify_agent","role":"api-implementer","task_type":"implementation",
                "group":group,"task_id":id,"agent_handle":handle,"query":["task",id],
                "next":{"when":"updated_assignment_forwarded","command":["report","--file","<receipt.json>"],
                "receipt":{"kind":"assignment_notified","group":group,"assignment_id":id,"agent_handle":handle,"revision":revision}}}),
            );
        }
        let state = if dispatch {
            "started"
        } else {
            "<running|exited>"
        };
        let mut action = json!({
            "kind": if dispatch { "dispatch_agent" } else { "check_agent" },
            "role":"api-implementer", "task_type":"implementation", "task_id":id,
            "group":group, "query":["task",id],
            "next":{
                "when": if dispatch { "agent_handle_received" } else { "runtime_state_observed" },
                "command":["report","--file","<receipt.json>"],
                "receipt":{"kind":"implementers","workers":[{
                    "group":group,"assignment_id":id,"agent_handle":handle,"state":state
                }]}
            }
        });
        if !dispatch {
            action["agent_handle"] = json!(handle);
        }
        Some(action)
    }

    pub(in crate::handoff) fn notified(
        &mut self,
        group: &str,
        id: Uuid,
        handle: &str,
        revision: Uuid,
    ) -> Result<()> {
        let assignment = self
            .work
            .get_mut(group)
            .and_then(|work| work.assignment.as_mut())
            .context("no active assignment for this group")?;
        ensure!(
            assignment.id == id
                && assignment.agent_handle.as_deref() == Some(handle)
                && assignment.pending_update == Some(revision),
            "assignment changed; read status for the current update"
        );
        assignment.pending_update = None;
        Ok(())
    }

    pub(in crate::handoff) fn assignments(&self, pending_policy: &BTreeSet<u64>) -> Value {
        Value::Array(
            self.worker_states(pending_policy)
                .map(|(name, group, assignment, status)| {
                    worker_detail(name, group, assignment, status)
                })
                .collect(),
        )
    }

    fn worker_status(
        &self,
        name: &str,
        group: &Group,
        assignment: &Assignment,
        pending_policy: &BTreeSet<u64>,
        now: DateTime<Utc>,
    ) -> WorkerStatus {
        if self.has_target_work(name, group, pending_policy) {
            target_worker_status(assignment, now)
        } else {
            WorkerStatus::WaitingForEngine
        }
    }

    /// Case continuations need only the assignment identity. Compute work
    /// status and expand items only for the first task page.
    pub(in crate::handoff) fn assignment(
        &self,
        id: &str,
        detail_policy: Option<&BTreeSet<u64>>,
    ) -> Option<(&str, Value)> {
        let key = Uuid::try_parse(id).ok()?;
        if key.simple().encode_lower(&mut Uuid::encode_buffer()) != id {
            return None;
        }
        let (name, group, assignment) = self.work.iter().find_map(|(name, group)| {
            let assignment = group.assignment.as_ref()?;
            (assignment.id == key).then_some((name, group, assignment))
        })?;
        let row = if let Some(pending) = detail_policy {
            let status = self.worker_status(name, group, assignment, pending, Utc::now());
            worker_detail(name, group, assignment, status)
        } else {
            json!({"group":name, "assignment_id":id})
        };
        Some((name, row))
    }
}

fn worker_detail(
    group: &str,
    work: &Group,
    assignment: &Assignment,
    status: WorkerStatus,
) -> Value {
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
}
