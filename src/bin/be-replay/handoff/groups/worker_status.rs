//! Coordinator-facing work for reserved implementer assignments.
use std::{collections::BTreeSet, path::Path};

use anyhow::{Context, Result, ensure};
use chrono::Utc;
use serde::Serialize;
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
            } else if assignment.pending_update.is_some() {
                WorkerStatus::UpdateRequired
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
                WorkerStatus::CheckRequired | WorkerStatus::UpdateRequired => check += 1,
                WorkerStatus::Running | WorkerStatus::WaitingForEngine => {}
            }
        }
        (dispatch, check)
    }

    pub(in crate::handoff) fn next_worker(&self, pending: &BTreeSet<u64>) -> Option<Value> {
        let (group, _, assignment, status) = self
            .worker_states(pending)
            .filter(|row| {
                matches!(
                    row.3,
                    WorkerStatus::DispatchRequired
                        | WorkerStatus::CheckRequired
                        | WorkerStatus::UpdateRequired
                )
            })
            .min_by_key(|row| match row.3 {
                WorkerStatus::UpdateRequired => 0,
                WorkerStatus::DispatchRequired => 1,
                _ => 2,
            })?;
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
