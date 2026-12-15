//! Check the logical queue at capture time, independently of its Redis transport.
use anyhow::{Context, Result, ensure};
use std::collections::HashMap;
use traffic_model::observation::{
    RequestScope,
    scheduler::{Action, SchedulerEvent},
};
use uuid::Uuid;

#[derive(Default)]
pub(super) struct Jobs {
    registered: HashMap<String, serde_json::Value>,
    queued: HashMap<(String, u32), (String, RequestScope, serde_json::Value)>,
    active: HashMap<(String, u32), (String, RequestScope, Uuid)>,
}

impl Jobs {
    pub(super) fn idle(&self) -> bool {
        self.active.is_empty()
    }

    pub(super) fn observe(&mut self, job: &SchedulerEvent) -> Result<()> {
        let scope = job.context.scope;
        let execution = (job.name.clone(), scope, job.context.task_id);
        match &job.action {
            Action::Register { payload, .. } => ensure!(
                self.registered
                    .insert(job.name.clone(), payload.clone())
                    .is_none(),
                "duplicate periodic job {}",
                job.name
            ),
            Action::Submit {
                id,
                attempt,
                periodic,
                payload,
                ..
            } => {
                if *periodic {
                    ensure!(
                        scope == RequestScope::Process
                            && self.registered.get(&job.name) == Some(payload),
                        "unregistered periodic job {}",
                        job.name
                    );
                } else if *attempt > 0 {
                    ensure!(
                        self.active.get(&(id.clone(), attempt - 1)) == Some(&execution),
                        "retry has no active parent"
                    );
                }
                ensure!(
                    self.queued
                        .insert(
                            (id.clone(), *attempt),
                            (job.name.clone(), scope, payload.clone())
                        )
                        .is_none(),
                    "duplicate job submission"
                );
            }
            Action::Start {
                id,
                attempt,
                backlog,
                payload,
            } => {
                let key = (id.clone(), *attempt);
                let submission = self.queued.remove(&key);
                if *backlog {
                    ensure!(
                        scope == RequestScope::Process && submission.is_none(),
                        "invalid backlog job"
                    );
                } else {
                    ensure!(
                        submission.context("job start without a recorded submission")?
                            == (job.name.clone(), scope, payload.clone()),
                        "job changed scope, name or payload after submission"
                    );
                }
                ensure!(
                    self.active.insert(key, execution).is_none(),
                    "duplicate job start"
                );
            }
            Action::Finish { id, attempt, .. } => {
                ensure!(
                    self.active.remove(&(id.clone(), *attempt)) == Some(execution),
                    "job finish without matching start"
                );
            }
            Action::Revoke {
                id,
                attempt,
                backlog,
            } => {
                if *backlog {
                    let key = (id.clone(), *attempt);
                    ensure!(
                        scope == RequestScope::Process
                            && !self.queued.contains_key(&key)
                            && !self.active.contains_key(&key),
                        "invalid backlog revocation"
                    );
                    return Ok(());
                }
                let queued = self
                    .queued
                    .remove(&(id.clone(), *attempt))
                    .context("revoked job was not queued")?;
                ensure!(queued.0 == job.name, "revoked job changed name");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use traffic_model::observation::{RequestObservation, scheduler::Outcome};

    #[test]
    fn job_requires_submission_same_scope_payload_and_finish_owner() -> Result<()> {
        let mut jobs = Jobs::default();
        let mut job = SchedulerEvent {
            name: "example".into(),
            context: RequestObservation {
                scope: RequestScope::Case {
                    case_id: Uuid::new_v4(),
                },
                operation_id: Uuid::new_v4(),
                task_id: Uuid::new_v4(),
            },
            action: Action::Start {
                id: "1".into(),
                attempt: 0,
                backlog: false,
                payload: json!(1),
            },
        };
        let start = job.action.clone();
        assert!(jobs.observe(&job).is_err());
        job.action = Action::Submit {
            id: "1".into(),
            attempt: 0,
            periodic: false,
            delay_ms: 0,
            payload: json!(1),
        };
        jobs.observe(&job)?;
        job.context.task_id = Uuid::new_v4();
        job.action = start;
        jobs.observe(&job)?;
        assert!(!jobs.idle());
        job.action = Action::Finish {
            id: "1".into(),
            attempt: 0,
            status: Outcome::Success,
            result: json!(true),
        };
        jobs.observe(&job)?;
        assert!(jobs.idle());
        assert!(jobs.observe(&job).is_err());
        Ok(())
    }

    #[test]
    fn only_preexisting_process_jobs_can_expire_without_submission() -> Result<()> {
        let mut jobs = Jobs::default();
        let revoke = |backlog| Action::Revoke {
            id: "old".into(),
            attempt: 1,
            backlog,
        };
        let mut job = SchedulerEvent {
            name: "example".into(),
            context: RequestObservation {
                scope: RequestScope::Process,
                operation_id: Uuid::new_v4(),
                task_id: Uuid::new_v4(),
            },
            action: revoke(false),
        };
        assert!(jobs.observe(&job).is_err());
        job.action = revoke(true);
        jobs.observe(&job)?;
        job.context.scope = RequestScope::Case {
            case_id: Uuid::new_v4(),
        };
        assert!(jobs.observe(&job).is_err());
        job.context.scope = RequestScope::Process;
        jobs.queued.insert(
            ("old".into(), 1),
            (job.name.clone(), job.context.scope, json!(null)),
        );
        assert!(jobs.observe(&job).is_err());
        job.action = revoke(false);
        jobs.observe(&job)?;
        assert!(jobs.queued.is_empty());
        Ok(())
    }
}
