//! Select one coordinator operation independently of the task accepting a delivery.
use std::{collections::BTreeMap, path::Path};

use anyhow::{Result, ensure};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use traffic_e2e::policy_evidence;

use super::{DispatchState, Registration, Workflow};

mod decision;
pub(crate) use decision::{Decision, Publication, Waiting};

#[derive(Serialize)]
pub(crate) struct ActionContext<'a> {
    pub branch: &'a str,
    pub recording_id: &'a str,
    pub run_key: &'a str,
    pub attempt: Option<&'a str>,
    pub head: &'a str,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AgentState {
    Running,
    Delivered,
    Exited,
}

#[derive(Debug, Deserialize, Serialize)]
struct Observation {
    handle: String,
    checked: DateTime<Utc>,
    state: AgentState,
    artifact: Option<String>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct Coordinator {
    serial: u64,
    signature: Option<String>,
    accepted: BTreeMap<String, String>,
    issued: BTreeMap<String, Value>,
    observations: BTreeMap<String, Observation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resolved_setup: Option<(uuid::Uuid, String)>,
}

impl Coordinator {
    pub fn resolve_setup(&mut self, attempt: uuid::Uuid, commit: String) {
        self.resolved_setup = Some((attempt, commit));
    }

    pub fn setup_resolved(&self, attempt: &str, head: &str) -> bool {
        self.resolved_setup
            .as_ref()
            .is_some_and(|(id, commit)| Some(*id) == attempt.parse().ok() && commit == head)
    }

    pub(super) fn clear_handles(&mut self) {
        self.signature = None;
        self.issued.clear();
        self.accepted.clear();
        self.observations.clear();
    }

    pub fn cursor(&self) -> String {
        format!(
            "{}:{}",
            self.serial,
            self.signature.as_deref().unwrap_or("initial")
        )
    }

    pub fn publish(&mut self, context: &ActionContext<'_>, decision: &Decision) -> Result<bool> {
        // A reconstructed checkpoint may start from an earlier serial. Bind the
        // cursor to the actual operation and attempt as well. A transition to
        // waiting must wake observers, including after an accepted receipt.
        let signature = policy_evidence::digest(&serde_json::to_vec(&(context, decision))?);
        if self.signature.as_ref() == Some(&signature) {
            return Ok(false);
        }
        self.serial = self
            .serial
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("action cursor exhausted"))?;
        self.signature = Some(signature);
        if let Some((task, template)) = decision.receipt() {
            self.issued.retain(|_, issued| issued["task_id"] != *task);
            self.issued
                .insert(self.cursor(), json!({"task_id":task,"receipt":template}));
        }
        Ok(true)
    }

    pub fn already_accepted(&self, cursor: &str, digest: &str) -> Result<bool> {
        let Some(prior) = self.accepted.get(cursor) else {
            return Ok(false);
        };
        ensure!(
            prior == digest,
            "a different receipt was already accepted for this action"
        );
        Ok(true)
    }

    pub fn validate_receipt(&self, cursor: &str, body: &Value) -> Result<()> {
        let template = self
            .issued
            .get(cursor)
            .ok_or_else(|| anyhow::anyhow!("stale action cursor; read status"))?;
        ensure!(
            receipt_matches(&template["receipt"], body),
            "receipt does not match the issued action"
        );
        Ok(())
    }

    pub fn accept(&mut self, cursor: String, digest: String) {
        if self.cursor() == cursor {
            self.signature = None;
        }
        self.issued.remove(&cursor);
        self.accepted.insert(cursor, digest);
    }

    pub(super) fn dispatched(&mut self, id: String, handle: String, state: DispatchState) {
        match state {
            DispatchState::Started => {
                self.observations.insert(
                    id,
                    Observation {
                        handle,
                        checked: Utc::now(),
                        state: AgentState::Running,
                        artifact: None,
                    },
                );
            }
            DispatchState::Exited => {
                self.observations.remove(&id);
            }
        }
    }

    pub(super) fn observed(
        &mut self,
        binding: &Registration,
        state: AgentState,
        artifact: Option<String>,
    ) -> Result<()> {
        match state {
            AgentState::Delivered => ensure!(
                artifact.as_deref().is_some_and(|path| {
                    Path::new(path).is_absolute() && !path.chars().any(char::is_control)
                }),
                "delivered status requires an absolute artifact path"
            ),
            AgentState::Running | AgentState::Exited => ensure!(
                artifact.is_none(),
                "only delivered status accepts an artifact path"
            ),
        }
        let prior = self
            .observations
            .get(&binding.task_id)
            .filter(|obs| obs.handle == binding.agent_handle);
        if let Some(prior) = prior
            && prior.state == AgentState::Delivered
        {
            ensure!(
                state == AgentState::Delivered && prior.artifact == artifact,
                "delivery already recorded for this agent"
            );
            return Ok(());
        }
        // Only a matching, undelivered task can be released by a runtime
        // observation. Explicit dispatch replacement remains a separate action.
        if state == AgentState::Exited {
            return Ok(());
        }
        self.observations.insert(
            binding.task_id.clone(),
            Observation {
                handle: binding.agent_handle.clone(),
                checked: Utc::now(),
                state,
                artifact,
            },
        );
        Ok(())
    }
}

fn receipt_matches(template: &Value, actual: &Value) -> bool {
    match template {
        Value::Object(fields) => {
            actual.is_object()
                && fields
                    .iter()
                    .all(|(k, v)| actual.get(k).is_some_and(|a| receipt_matches(v, a)))
        }
        Value::Array(items) => actual.as_array().is_some_and(|a| {
            a.len() == items.len() && items.iter().zip(a).all(|(t, v)| receipt_matches(t, v))
        }),
        Value::String(s) if s == "<agent_handle>" => actual
            .as_str()
            .is_some_and(|v| !v.trim().is_empty() && v != s),
        Value::String(s) if s.starts_with('<') => actual.as_str().is_some_and(|v| {
            s.trim_matches(['<', '>'])
                .split('|')
                .any(|option| option == v)
        }),
        _ => template == actual,
    }
}

fn task_type(task: &Value) -> &'static str {
    match task["requirement"].as_str() {
        Some("policy_review_required")
            if !task["timer_review"].is_null() && task["pending_count"] == 0 =>
        {
            "timer-review"
        }
        Some("policy_review_required") => "policy-review",
        Some("api_grouping_required") => "api-grouping",
        Some("lookahead_ownership_required") => "lookahead-ownership",
        Some("integration_required") => "integration",
        Some("pre_final_required") => "pre-final",
        _ => "event-ownership",
    }
}

/// A resolved workflow decision before agent observations and time select its
/// current coordinator action. It carries no sequence sets or evidence body.
#[derive(Deserialize, Serialize)]
pub(crate) struct WorkIntent(Intent);

#[derive(Deserialize, Serialize)]
enum Intent {
    Workers {
        allowed: bool,
    },
    Dispatch(Specialist),
    Await {
        specialist: Specialist,
        agent_handle: String,
        submission_ready: bool,
        allow_workers: bool,
    },
}

#[derive(Deserialize, Serialize)]
struct Specialist {
    id: String,
    role: String,
    task_type: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    prefer_case_workers: bool,
}

impl WorkIntent {
    pub(crate) fn from_workflow(raw: &Value) -> Option<Self> {
        let kind = raw["kind"].as_str()?;
        let task = &raw["details"]["task"];
        let allow_workers = task["requirement"] != "api_grouping_required";
        if matches!(
            kind,
            "wait_required"
                | "implementation_required"
                | "dispatch_required"
                | "worker_status_required"
        ) || raw["role"] == "api-implementer"
            && matches!(kind, "dispatch_agent" | "notify_agent" | "check_agent")
        {
            return Some(Self(Intent::Workers {
                allowed: allow_workers,
            }));
        }
        if !matches!(kind, "dispatch_task" | "await_delivery") {
            return None;
        }
        let specialist = Specialist {
            id: task["task_id"].as_str()?.to_owned(),
            role: task["role"].as_str()?.to_owned(),
            task_type: task_type(task).to_owned(),
            prefer_case_workers: task["prefer_case_workers"] == true,
        };
        Some(Self(if kind == "dispatch_task" {
            Intent::Dispatch(specialist)
        } else {
            Intent::Await {
                specialist,
                agent_handle: task["agent_handle"].as_str()?.to_owned(),
                submission_ready: task["submission_ready"] != false,
                allow_workers,
            }
        }))
    }

    pub(crate) fn resolve(
        &self,
        coordinator: &Coordinator,
        next_worker: impl FnOnce() -> Option<Value>,
    ) -> Decision {
        match &self.0 {
            Intent::Workers { allowed } => Decision::worker(allowed.then(next_worker).flatten()),
            Intent::Dispatch(Specialist {
                id,
                role,
                task_type,
                prefer_case_workers,
            }) => {
                if *prefer_case_workers && let Some(worker) = next_worker() {
                    return Decision::Action(worker);
                }
                Decision::Action(json!({
                    "kind":"dispatch_agent","role":role,"task_type":task_type,"task_id":id,
                    "query":["task",id], "next":{"when":"agent_handle_received","command":["report","--file","<receipt.json>"],
                    "receipt":{"kind":"task_dispatch","task_id":id,"state":"started","agent_handle":"<agent_handle>"}}
                }))
            }
            Intent::Await {
                specialist:
                    Specialist {
                        id,
                        role,
                        task_type,
                        ..
                    },
                agent_handle,
                submission_ready,
                allow_workers,
            } => {
                let observation = coordinator
                    .observations
                    .get(id)
                    .filter(|obs| agent_handle == &obs.handle);
                if let Some(obs) = observation
                    && obs.state == AgentState::Delivered
                    && *submission_ready
                {
                    let command = if role == "code-integrator" {
                        json!(["report", "--file", obs.artifact])
                    } else {
                        json!(["plan", "--findings", obs.artifact])
                    };
                    return Decision::Action(
                        json!({"kind":"submit_delivery","role":role,"task_type":task_type,"task_id":id,
                        "agent_handle":agent_handle,"command":command}),
                    );
                }
                if *allow_workers && let Some(worker) = next_worker() {
                    return Decision::Action(worker);
                }
                if observation.is_none_or(|obs| {
                    let age = Utc::now() - obs.checked;
                    obs.state == AgentState::Running
                        && !(TimeDelta::zero()..TimeDelta::minutes(1)).contains(&age)
                }) {
                    return Decision::Action(
                        json!({"kind":"check_agent","role":role,"task_id":id,"agent_handle":agent_handle,"query":["task",id],
                        "next":{"when":"runtime_state_observed","command":["report","--file","<receipt.json>"],
                        "on_delivered":{"artifact":"<absolute path to the agent delivery>"},
                        "receipt":{"kind":"task_status","task_id":id,"agent_handle":agent_handle,"state":"<running|delivered|exited>"}}}),
                    );
                }
                let task_id = id.clone();
                let role = role.clone();
                let agent_handle = agent_handle.clone();
                Decision::Wait(
                    if observation.is_some_and(|obs| obs.state == AgentState::Delivered) {
                        Waiting::DeliveryHeld {
                            task_id,
                            role,
                            agent_handle,
                        }
                    } else {
                        Waiting::AwaitingAgent {
                            task_id,
                            role,
                            agent_handle,
                        }
                    },
                )
            }
        }
    }
}

impl Workflow {
    /// The internal delegated task remains available to plan/report while workers are launched.
    pub fn coordinator_action(&self, raw: &Value) -> Decision {
        let next_worker = || {
            self.groups
                .next_worker(&self.policy_findings.pending_sequences())
        };
        if let Some(intent) = WorkIntent::from_workflow(raw) {
            return intent.resolve(&self.coordinator, next_worker);
        }
        if matches!(
            raw["kind"].as_str(),
            Some(
                "dispatch_required"
                    | "worker_status_required"
                    | "engine_update_required"
                    | "setup_required"
            )
        ) && raw["details"]["task"]["requirement"] != "api_grouping_required"
            && let Some(worker) = next_worker()
        {
            return Decision::Action(worker);
        }
        if raw.is_null() {
            Decision::Wait(Waiting::AwaitingWork)
        } else {
            Decision::Action(raw.clone())
        }
    }

    pub fn assignment_detail(
        &self,
        query: &super::CaseQuery<'_>,
        cursor: Option<&str>,
    ) -> Result<Option<Value>> {
        let policy = cursor
            .is_none()
            .then(|| self.policy_findings.pending_sequences());
        let Some((group, mut assignment)) =
            self.groups.assignment(query.assignment, policy.as_ref())
        else {
            ensure!(
                cursor.is_none(),
                "Case assignment changed; refresh the task"
            );
            return Ok(None);
        };
        self.attach_api_cases(&mut assignment, group, query, cursor)?;
        if cursor.is_none() {
            let items = self.policy_findings.for_group(group);
            if !items.is_empty() {
                assignment["policy_findings"] = json!(items);
            }
            assignment["guide"] = super::guidance::worker_guide(query.assignment, group);
        }
        Ok(Some(assignment))
    }
}
