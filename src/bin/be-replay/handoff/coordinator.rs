//! Select one coordinator operation independently of the task accepting a delivery.
use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use traffic_e2e::policy_evidence;

use super::{DispatchState, Registration, Workflow};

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

    pub fn cursor(&self, scope: &str) -> String {
        format!("{scope}/{}", self.serial)
    }

    pub fn publish(
        &mut self,
        scope: &str,
        action: &Value,
        attempt: &Value,
        head: &str,
    ) -> Result<bool> {
        let signature = if action.is_null() {
            None
        } else {
            Some(policy_evidence::digest(&serde_json::to_vec(&(
                action, attempt, head,
            ))?))
        };
        if signature == self.signature {
            return Ok(false);
        }
        if signature.is_some() {
            self.serial = self
                .serial
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("action cursor exhausted"))?;
        }
        if let Some(template) = action["next"].get("receipt") {
            self.issued
                .retain(|_, issued| issued["task_id"] != action["task_id"]);
            self.issued.insert(
                self.cursor(scope),
                json!({"task_id":action["task_id"],"receipt":template}),
            );
        }
        self.signature = signature;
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

    pub fn accept(&mut self, scope: &str, cursor: String, digest: String) {
        if self.cursor(scope) == cursor {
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
        ensure!(
            state != AgentState::Delivered
                || artifact.as_ref().is_some_and(|p| !p.trim().is_empty()),
            "delivered status requires the artifact path"
        );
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

impl Workflow {
    /// The internal delegated task remains available to plan/report while workers are launched.
    pub fn coordinator_action(&self, raw: &Value) -> Value {
        let task = &raw["details"]["task"];
        let id = &task["task_id"];
        let role = &task["role"];
        let kind = raw["kind"].as_str();
        if kind == Some("dispatch_task") {
            return json!({"kind":"dispatch_agent","role":role,"task_type":task_type(task),"task_id":id,
                "query":["task",id], "next":{"when":"agent_handle_received","command":["report","--file","<receipt.json>"],
                "receipt":{"kind":"task_dispatch","task_id":id,"state":"started","agent_handle":"<agent_handle>"}}});
        }
        let handle = &task["agent_handle"];
        let observation = id
            .as_str()
            .and_then(|id| self.coordinator.observations.get(id))
            .filter(|obs| handle == &obs.handle);
        if kind == Some("await_delivery")
            && let Some(obs) = observation
            && obs.state == AgentState::Delivered
            && task["submission_ready"] != false
        {
            let command = if role == "code-integrator" {
                json!(["report", "--file", obs.artifact])
            } else {
                json!(["plan", "--findings", obs.artifact])
            };
            return json!({"kind":"submit_delivery","role":role,"task_type":task_type(task),"task_id":id,
                "agent_handle":handle,"command":command});
        }
        if matches!(
            kind,
            Some(
                "await_delivery"
                    | "dispatch_required"
                    | "worker_status_required"
                    | "implementation_required"
                    | "wait_required"
                    | "engine_update_required"
                    | "setup_required"
            )
        ) && task["requirement"] != "api_grouping_required"
            && let Some(worker) = self
                .groups
                .next_worker(&self.policy_findings.pending_sequences())
        {
            return worker;
        }
        match kind {
            Some("await_delivery")
                if observation.is_none_or(|obs| {
                    obs.state == AgentState::Running
                        && Utc::now() - obs.checked >= TimeDelta::minutes(1)
                }) =>
            {
                json!({"kind":"check_agent","role":role,"task_id":id,"agent_handle":handle,"query":["task",id],
                    "next":{"when":"runtime_state_observed","command":["report","--file","<receipt.json>"],
                    "on_delivered":{"artifact":"<absolute path to the agent delivery>"},
                    "receipt":{"kind":"task_status","task_id":id,"agent_handle":handle,"state":"<running|delivered|exited>"}}})
            }
            Some("await_delivery" | "implementation_required" | "wait_required") => Value::Null,
            _ => raw.clone(),
        }
    }

    pub fn assignment_detail(&self, id: &str) -> Option<Value> {
        let mut assignment = self
            .groups
            .assignments(&self.policy_findings.pending_sequences())
            .as_array()?
            .iter()
            .find(|row| row["assignment_id"] == id)
            .cloned()?;
        let findings = self.policy_findings_detail();
        let items: Vec<_> = findings
            .as_array()?
            .iter()
            .filter(|f| f["owner"]["group"] == assignment["group"])
            .collect();
        if !items.is_empty() {
            assignment["policy_findings"] = json!(items);
        }
        if let Some(cases) = self.api_case_details(&assignment["group"]) {
            assignment["api_cases"] = cases;
        }
        Some(assignment)
    }
}
