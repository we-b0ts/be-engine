//! Present handoff work and the coordinator's available worker actions.

use serde_json::{Value, json};
use traffic_e2e::E2eEventSessionState;

use super::{Fix, Ownership, RunningWorkers, Workflow};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AssignmentDetail {
    Summary,
    Full,
}

const DISPATCH: &str = "dispatch_required";
const CHECK_WORKERS: &str = "worker_status_required";

impl Workflow {
    pub(crate) fn running_workers(&self) -> RunningWorkers {
        self.groups
            .running_workers(&self.policy_findings.pending_sequences())
    }

    pub fn first_run_action(&self) -> Option<Value> {
        let queued = self.groups.queued_api_groups();
        (queued > 0).then(|| json!({
            "kind":"implementation_required",
            "summary":"Follow active implementers and report a finished delivery to free a slot for the remaining API groups.",
            "details":{"role":"api-implementer", "queued_api_groups":queued}
        }))
    }

    pub fn implementation_action(&self) -> Value {
        let (kind, summary) = if self.groups.has_active_assignments() {
            (
                "implementation_required",
                "Follow the registered implementers and submit confirmations and completed repairs.",
            )
        } else {
            (
                "wait_required",
                "Wait for an available implementer or an updated handoff.",
            )
        };
        json!({
            "kind":kind, "summary":summary,
            "details":{"role":"api-implementer"}
        })
    }

    pub fn repair_action(&self, owner: &Ownership) -> Value {
        if let Some(blocker) = self.coverage_blocker() {
            return blocker;
        }
        let mut action = self.implementation_action();
        action["details"]["group"] = json!(owner.group);
        action["details"]["scope"] = json!(owner.scope);
        action
    }

    pub fn prioritize_worker_action(
        &self,
        mut action: Value,
        state: E2eEventSessionState,
    ) -> Value {
        if matches!(
            action["details"]["reason"].as_str(),
            Some(
                "engine_changed"
                    | "target_code_changed"
                    | "timer_plan_changed"
                    | "reviewed_request_policy_changed"
                    | "diagnostic_prefix_verified"
                    | "primary_dispatch_plan_changed"
                    | "generated_input_added"
                    | "http_exchange_added"
                    | "mysql_literal_added"
                    | "task_parent_added"
            )
        ) && self.groups.needs_api_dispatch()
        {
            action = self
                .first_run_action()
                .unwrap_or_else(|| self.implementation_action());
        }
        let worker_gate = match action["kind"].as_str() {
            Some("advance_required") => state == E2eEventSessionState::NotStarted,
            Some("implementation_required" | "wait_required") => {
                state != E2eEventSessionState::Running
            }
            _ => false,
        };
        if worker_gate && let Some(work) = self.worker_actions().next() {
            return work;
        }
        action
    }

    pub fn attach_handoff(&self, output: &mut Value, detail: AssignmentDetail) {
        if let Some(window) = self.read_window_progress() {
            output["handoff"]["window"] = window;
        }
        let findings = self.policy_findings_summary();
        let has_findings = findings.is_some();
        if let Some(summary) = findings {
            output["handoff"]["policy_findings"] = summary;
        }
        let action = &output["action"];
        if matches!(
            action["kind"].as_str(),
            Some("configuration_commit_required" | "complete")
        ) || action["details"]["task"]["requirement"] == "api_grouping_required"
        {
            return;
        }

        let integration = action["details"]["task"]["requirement"] == "integration_required";
        let gap = (action["details"]["reason"] == "reported_engine_gap")
            .then(|| {
                self.groups
                    .gap_for_sequence(action["details"]["seq"].as_u64()?)
            })
            .flatten();
        let assignments_needed = matches!(
            action["kind"].as_str(),
            Some(DISPATCH | CHECK_WORKERS | "implementation_required")
        );
        let parallel: Vec<_> = self
            .worker_actions()
            .filter(|work| work["kind"] != action["kind"])
            .map(|mut work| {
                if detail == AssignmentDetail::Summary {
                    work["query"] = assignment_query();
                }
                work
            })
            .collect();
        if !parallel.is_empty() {
            output["parallel_actions"] = json!(parallel);
        }
        if integration {
            let task = &mut output["action"]["details"]["task"];
            task["ready_fixes"] = json!(self.groups.ready_fixes().count());
            let plan_count = self.rule_plans.pending().count();
            if plan_count > 0 {
                task["ready_rule_plans"] = json!(plan_count);
            }
        }
        if detail == AssignmentDetail::Full {
            if has_findings {
                output["handoff"]["policy_findings"]["items"] = self.policy_findings_detail();
            }
            if self.groups.has_active_assignments() {
                output["handoff"]["assignments"] = self
                    .groups
                    .assignments(&self.policy_findings.pending_sequences());
            }
            if let Some(gap) = gap {
                output["handoff"]["engine_gap"] = json!({"evidence": gap.evidence});
            }
            if integration {
                output["handoff"]["fixes"] = json!(
                    self.groups
                        .ready_fixes()
                        .map(fix_summary)
                        .collect::<Vec<_>>()
                );
                let plans = self.rule_plans.summaries();
                if !plans.is_empty() {
                    output["handoff"]["rule_plans"] = json!(plans);
                }
            }
        } else if (assignments_needed || integration || gap.is_some() || has_findings)
            && output["action"].get("query").is_none()
        {
            output["action"]["query"] = assignment_query();
        }
    }

    fn worker_actions(&self) -> impl Iterator<Item = Value> {
        let (dispatch, check) = self
            .groups
            .worker_action_counts(&self.policy_findings.pending_sequences());
        [
            worker_action(
                DISPATCH,
                "Start the unregistered implementers and report their runtime handles.",
                dispatch,
            ),
            worker_action(
                CHECK_WORKERS,
                "Check the registered implementers in the agent runtime and report their states.",
                check,
            ),
        ]
        .into_iter()
        .flatten()
    }
}

fn worker_action(kind: &str, summary: &str, count: usize) -> Option<Value> {
    (count > 0).then(|| {
        json!({
            "kind":kind, "summary":summary,
            "details":{"role":"api-implementer", "count":count}
        })
    })
}

fn assignment_query() -> Value {
    json!(["status", "--with-assignments"])
}

fn fix_summary(fix: &Fix) -> Value {
    if fix.sequences.len() <= 32 {
        return json!(fix);
    }
    json!({
        "group": fix.group,
        "assignment_id": fix.assignment_id.simple().to_string(),
        "commit": fix.commit,
        "sequence_count": fix.sequences.len(),
        "checks": fix.checks,
        "policy_findings": fix.policy_findings
    })
}
