//! Scoped specialist task identities and dispatch-to-delivery transitions.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use traffic_e2e::policy_evidence;
use uuid::Uuid;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Registration {
    pub task_id: String,
    pub agent_handle: String,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DispatchState {
    Started,
    Exited,
}

pub(super) fn valid_agent_handle(handle: &str) -> bool {
    let trimmed = handle.trim();
    !trimmed.is_empty()
        && handle.len() <= 4096
        && !handle.chars().any(char::is_control)
        && !(trimmed.starts_with('<') && trimmed.ends_with('>'))
}

impl super::Workflow {
    pub(super) fn register_specialist(
        &mut self,
        task: &Task,
        binding: Registration,
        state: DispatchState,
    ) -> Result<()> {
        let registration = if task.is_lookahead() {
            &mut self
                .window
                .as_mut()
                .context("no active assignment batch")?
                .registration
        } else {
            &mut self.task_registration
        };
        let existing = registration.as_ref() == Some(&binding);
        task.register(registration, binding.clone(), state)?;
        // A repeated start cannot undo a later delivery from that handle.
        if !existing || matches!(state, DispatchState::Exited) {
            self.coordinator
                .dispatched(binding.task_id, binding.agent_handle, state);
        }
        Ok(())
    }
}

enum Requirement {
    Grouping {
        ungrouped_apis: usize,
    },
    Ownership {
        attempt_id: String,
        seq: u64,
    },
    PolicyReview {
        attempt_id: String,
        seq: Option<u64>,
        evidence: Value,
    },
    Lookahead {
        attempt_id: String,
        from_seq: u64,
        through_seq: u64,
        sequence_count: usize,
    },
    Integration {
        attempt_id: String,
        ready_fixes: usize,
        seq: Option<u64>,
    },
    PreFinal {
        attempt_id: String,
        verified_commit: Option<String>,
        quality_check: String,
    },
}

pub(crate) struct Task {
    id: String,
    requirement: Requirement,
}

impl Task {
    pub fn grouping(recording_id: &str, run_key: &str, head: &str, ungrouped_apis: usize) -> Self {
        Self::new(
            json!(["api_grouping_required", recording_id, run_key, head]),
            Requirement::Grouping { ungrouped_apis },
        )
    }

    pub fn ownership(
        run_key: &str,
        attempt_id: &str,
        seq: u64,
        rejected_assignment: Option<Uuid>,
    ) -> Self {
        let mut scope = json!(["ownership_required", run_key, attempt_id, seq]);
        if let Some(assignment) = rejected_assignment {
            scope
                .as_array_mut()
                .expect("ownership task identity")
                .push(json!(assignment));
        }
        Self::new(
            scope,
            Requirement::Ownership {
                attempt_id: attempt_id.to_owned(),
                seq,
            },
        )
    }

    pub fn policy_review(
        run_key: &str,
        attempt_id: &str,
        seq: Option<u64>,
        evidence: Value,
    ) -> Self {
        Self::new(
            json!(["policy_review_required", run_key, attempt_id, seq]),
            Requirement::PolicyReview {
                attempt_id: attempt_id.to_owned(),
                seq,
                evidence,
            },
        )
    }

    pub fn lookahead(
        run_key: &str,
        attempt_id: &str,
        from_seq: u64,
        through_seq: u64,
        sequence_count: usize,
        ownership_revision: usize,
    ) -> Self {
        let mut identity = json!([
            "lookahead_ownership_required",
            run_key,
            attempt_id,
            from_seq,
            through_seq
        ]);
        if ownership_revision > 0 {
            identity
                .as_array_mut()
                .unwrap()
                .push(json!(ownership_revision));
        }
        Self::new(
            identity,
            Requirement::Lookahead {
                attempt_id: attempt_id.to_owned(),
                from_seq,
                through_seq,
                sequence_count,
            },
        )
    }

    pub fn integration(
        run_key: &str,
        attempt_id: &str,
        ready_fixes: usize,
        seq: Option<u64>,
    ) -> Self {
        Self::new(
            json!(["integration_required", run_key, attempt_id, seq]),
            Requirement::Integration {
                attempt_id: attempt_id.to_owned(),
                ready_fixes,
                seq,
            },
        )
    }

    pub fn pre_final(
        run_key: &str,
        attempt_id: &str,
        verified_commit: Option<&str>,
        quality_check: &str,
    ) -> Self {
        Self::new(
            json!(["pre_final_required", run_key, attempt_id, quality_check]),
            Requirement::PreFinal {
                attempt_id: attempt_id.to_owned(),
                verified_commit: verified_commit.map(str::to_owned),
                quality_check: quality_check.to_owned(),
            },
        )
    }

    fn new(scope: Value, requirement: Requirement) -> Self {
        Self {
            id: policy_evidence::digest(scope.to_string().as_bytes()),
            requirement,
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn is_grouping(&self) -> bool {
        matches!(self.requirement, Requirement::Grouping { .. })
    }

    pub fn is_ownership(&self) -> bool {
        matches!(self.requirement, Requirement::Ownership { .. })
    }

    pub fn is_policy_review(&self) -> bool {
        matches!(self.requirement, Requirement::PolicyReview { .. })
    }

    pub fn is_lookahead(&self) -> bool {
        matches!(self.requirement, Requirement::Lookahead { .. })
    }

    pub fn is_pre_final(&self) -> bool {
        matches!(self.requirement, Requirement::PreFinal { .. })
    }

    pub fn action(&self, registration: Option<&Registration>) -> Value {
        let (role, mut task) = match &self.requirement {
            Requirement::Grouping { ungrouped_apis } => (
                "issue-analyst",
                json!({
                    "requirement":"api_grouping_required",
                    "ungrouped_apis":ungrouped_apis
                }),
            ),
            Requirement::Ownership { attempt_id, seq } => (
                "issue-analyst",
                json!({
                    "requirement":"ownership_required", "attempt_id":attempt_id, "seq":seq
                }),
            ),
            Requirement::PolicyReview {
                attempt_id,
                seq,
                evidence,
            } => {
                let mut task = evidence.clone();
                task["requirement"] = if (task["response_repairs"].is_object()
                    || task["http_header_repairs"].is_object())
                    && task["pending_count"] == 0
                    && task.get("timer_review").is_none()
                {
                    json!("ownership_required")
                } else {
                    json!("policy_review_required")
                };
                task["attempt_id"] = json!(attempt_id);
                if let Some(seq) = seq {
                    task["seq"] = json!(seq);
                }
                ("issue-analyst", task)
            }
            Requirement::Lookahead {
                attempt_id,
                from_seq,
                through_seq,
                sequence_count,
            } => (
                "issue-analyst",
                json!({
                    "requirement":"lookahead_ownership_required", "attempt_id":attempt_id,
                    "from_seq":from_seq, "through_seq":through_seq, "sequence_count":sequence_count,
                }),
            ),
            Requirement::Integration {
                attempt_id,
                ready_fixes,
                seq,
            } => {
                let mut task = json!({
                    "requirement":"integration_required", "attempt_id":attempt_id, "ready_fixes":ready_fixes
                });
                if let Some(seq) = seq {
                    task["seq"] = json!(seq);
                }
                ("code-integrator", task)
            }
            Requirement::PreFinal {
                attempt_id,
                verified_commit,
                quality_check,
            } => (
                "code-integrator",
                json!({
                    "requirement":"pre_final_required", "attempt_id":attempt_id,
                    "verified_commit":verified_commit, "quality_check":quality_check,
                    "review_command":["review","check","--task-id",self.id(),
                        "--agent-handle","<agent_handle>","--quality-check",quality_check]
                }),
            ),
        };
        task["role"] = json!(role);
        task["task_id"] = json!(self.id());
        let (kind, summary) = if let Some(registration) = self.matching(registration) {
            task["agent_handle"] = json!(registration.agent_handle);
            (
                "await_delivery",
                format!(
                    "Follow the registered {role} agent. Submit its reviewed delivery after it returns."
                ),
            )
        } else {
            (
                "dispatch_task",
                format!(
                    "Launch a {role} agent with this task's context. Register the handle returned by the runtime."
                ),
            )
        };
        json!({"kind":kind, "summary":summary, "details":{"task":task}})
    }

    pub fn register(
        &self,
        current: &mut Option<Registration>,
        update: Registration,
        state: DispatchState,
    ) -> Result<()> {
        ensure!(
            update.task_id == self.id(),
            "dispatch receipt is for a stale task"
        );
        ensure!(
            valid_agent_handle(&update.agent_handle),
            "invalid specialist agent_handle"
        );
        let registered = self.matching(current.as_ref());
        match state {
            DispatchState::Started => {
                ensure!(
                    registered.is_none_or(|registered| registered == &update),
                    "task already has a different registered agent handle; report its exit before replacing it"
                );
                *current = Some(update);
            }
            DispatchState::Exited => {
                ensure!(
                    registered == Some(&update),
                    "exit receipt must match the current registered task and agent handle"
                );
                *current = None;
            }
        }
        Ok(())
    }

    pub fn require_delivery(
        &self,
        current: Option<&Registration>,
        binding: &Registration,
    ) -> Result<()> {
        ensure!(binding.task_id == self.id(), "delivery is for a stale task");
        ensure!(
            self.matching(current) == Some(binding),
            "delivery must match the current registered task and agent handle"
        );
        Ok(())
    }

    fn matching<'a>(&self, registration: Option<&'a Registration>) -> Option<&'a Registration> {
        registration.filter(|value| value.task_id == self.id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_identity_tracks_scope_and_ignores_work_counts() {
        let grouping = Task::grouping("recording-a", "round", "head", 1);
        assert_eq!(
            grouping.id(),
            Task::grouping("recording-a", "round", "head", 3).id()
        );
        assert_ne!(
            grouping.id(),
            Task::grouping("recording-b", "round", "head", 1).id()
        );
        assert_ne!(
            grouping.id(),
            Task::grouping("recording-a", "round", "other-head", 1).id()
        );

        let integration = Task::integration("round", "attempt", 1, Some(5));
        assert_eq!(
            integration.id(),
            Task::integration("round", "attempt", 2, Some(5)).id()
        );
        assert_ne!(
            integration.id(),
            Task::integration("round", "attempt", 1, Some(6)).id()
        );
        assert_ne!(
            integration.id(),
            Task::ownership("round", "attempt", 5, None).id()
        );
    }

    #[test]
    fn deliveries_require_current_registration() {
        let task = Task::ownership("round", "attempt", 5, None);
        let first = Registration {
            task_id: task.id().to_owned(),
            agent_handle: "first".into(),
        };
        let replacement = Registration {
            agent_handle: "replacement".into(),
            ..first.clone()
        };
        let mut current = None;
        assert!(task.require_delivery(current.as_ref(), &first).is_err());
        task.register(&mut current, first.clone(), DispatchState::Started)
            .unwrap();
        task.register(&mut current, first.clone(), DispatchState::Started)
            .unwrap();
        assert!(
            task.register(&mut current, replacement.clone(), DispatchState::Started)
                .is_err()
        );
        task.register(&mut current, first.clone(), DispatchState::Exited)
            .unwrap();
        task.register(&mut current, replacement.clone(), DispatchState::Started)
            .unwrap();
        assert!(
            task.register(&mut current, first.clone(), DispatchState::Exited)
                .is_err()
        );
        assert!(task.require_delivery(current.as_ref(), &first).is_err());
        task.require_delivery(current.as_ref(), &replacement)
            .unwrap();
    }
}
