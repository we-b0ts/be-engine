//! Bounded progress for status and actionable, assignment-local worker guidance.
use super::Workflow;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Serialize, Deserialize)]
pub(crate) struct CaseProgress {
    phase: ReviewPhase,
    cases: usize,
    pending_cases: usize,
    pending_sequences: usize,
    ready_fixes: usize,
    ready_rule_plans: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<Focus>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ReviewPhase {
    Initial,
    Findings,
}

#[derive(Serialize, Deserialize)]
struct Focus {
    seq: u64,
    group: String,
    scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    api: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    case_request_seq: Option<u64>,
}

impl Workflow {
    pub fn integration_guide(&self, task: &Value) -> Value {
        let fixes: std::collections::BTreeSet<_> =
            self.groups.ready_fixes().map(|fix| &fix.commit).collect();
        let plans: Vec<_> = self.rule_plans.pending().map(|plan| plan.id()).collect();
        json!({
            "verify":"Merge every listed fix and apply the rule plans together in the assigned worktree. Test conflict resolutions.",
            "deliver":"Check the included sets against the merged HEAD. Return this receipt with the registered handle, full commit and checks for conflicts.",
            "candidate":{
                "kind":"candidate","task_id":task["task_id"],"attempt_id":task["attempt_id"],
                "agent_handle":task.get("agent_handle").and_then(Value::as_str).unwrap_or("<registered-handle>"),
                "commit":"<merged-HEAD>","included_fixes":fixes,"included_rule_plans":plans
            },
            "reference":"references/code-integrator.md"
        })
    }

    pub fn case_for_sequence(&self, seq: u64) -> Option<&traffic_e2e::session::CaseAssignment> {
        self.window
            .as_ref()?
            .case_assignments
            .as_ref()?
            .iter()
            .find(|case| case.findings.contains(&seq) || case.request_seq == seq)
    }

    pub fn case_progress(&self) -> Option<CaseProgress> {
        let cases = self.window.as_ref()?.case_assignments.as_ref()?;
        let pending = self.pending_case_deliveries();
        let owner = self.failure.as_ref().and_then(|failure| {
            let seq = failure.seq;
            let case = self.case_for_sequence(seq);
            let owner = self.failure_owner(seq).ok()??;
            Some(Focus {
                seq,
                group: owner.group.clone(),
                scope: owner.scope.clone(),
                api: case.map(|c| c.api.clone()),
                case_request_seq: case.map(|c| c.request_seq),
            })
        });
        Some(CaseProgress {
            phase: if self.preflight.is_some() {
                ReviewPhase::Initial
            } else {
                ReviewPhase::Findings
            },
            cases: cases.len(),
            pending_cases: cases
                .iter()
                .filter(|c| pending.contains(&c.request_seq))
                .count(),
            pending_sequences: pending.len(),
            ready_fixes: self.groups.ready_fixes().count(),
            ready_rule_plans: self.rule_plans.pending().count(),
            owner,
        })
    }
}

pub(crate) fn guide(view: &mut Value, progress: Option<&CaseProgress>) {
    if matches!(
        view["state"].as_str(),
        Some("running" | "passed" | "complete")
    ) {
        return;
    }
    if let Some(progress) = progress {
        view["case_review"] = json!(progress);
    }
    let attempt = view
        .get("attempt_id")
        .unwrap_or(&view["session"]["attempt_id"])
        .clone();
    let Some(failure) = view.get_mut("failure") else {
        return;
    };
    let Some(seq) = failure["seq"].as_u64() else {
        return;
    };
    let mut queries = json!({"event":["events","--seq",seq.to_string()]});
    if let Some(owner) = progress
        .and_then(|p| p.owner.as_ref())
        .filter(|o| o.seq == seq)
        && let Some(request) = owner.case_request_seq
    {
        queries["case"] = json!(["sequences", "--case-request-seq", request.to_string()]);
    }
    if let Some(admission) = failure["expected"]["dependency_sequence"].as_u64() {
        queries["dependency"] = json!(["dependency", admission.to_string()]);
    }
    if let Some(id) = failure["target_observation_id"].as_str()
        && attempt.is_string()
    {
        queries["target"] = json!(["target", "--attempt", attempt, id]);
    }
    if let Some(later) = failure["later_source_seq"].as_u64() {
        queries["later"] = json!(["events", "--seq", later.to_string()]);
    }
    if let Some(arrivals) = failure["request_context"]["arrivals"].as_array() {
        let targets: Vec<_> = arrivals
            .iter()
            .filter_map(|item| item["target_observation_id"].as_str())
            .filter(|id| {
                attempt.is_string() && Some(*id) != failure["target_observation_id"].as_str()
            })
            .map(|id| json!(["target", "--attempt", attempt, id]))
            .collect();
        if !targets.is_empty() {
            queries["other_targets"] = json!(targets);
        }
    }
    failure["queries"] = queries;
}

pub(super) fn worker_guide(id: &str, group: &Value) -> Value {
    json!({
        "sequences":["sequences","--assignment-id",id],
        "verify":"Use failure.queries to inspect the evidence. Check request_context scope and task binding before values. JSON comparison stops at the first blocking difference. Check the rest of the payload and follow the assigned Case or task through its last dependency, including post-response work. Fix related branches together.",
        "diagnosis":"references/api-implementer-diagnosis.md",
        "generated_inputs":"See references/generated-inputs.md. Trace the first differing field back to its producer. Check request_context.generated_inputs for recent Source observation numbers and counts by site, then compare owner, site and draw order. Instrument omitted Source inputs for future captures. Compare derived values exactly.",
        "deliver":"Return receipt files to the coordinator. Use confirmed for unchanged sequences, fixes for tested commits, or a rule plan for proven value semantics. Keep private recording corrections local. Cover every member before or with its Case request.",
        "confirmed":{"kind":"confirmed","assignment_id":id,"group":group,"format":"matches","sequences_file":"<matched-seqs.txt>"},
        "fixes":{"kind":"fixes","fixes":[{"group":group,"assignment_id":id,"sequences_file":"<repaired-seqs.txt>","commit":"<full-commit>","checks":["<focused test and result>"]}]},
        "reference":"references/api-implementer-delivery.md"
    })
}
