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
    let Some(seq) = view["failure"]["seq"].as_u64().filter(|seq| *seq > 0) else {
        return;
    };
    let repair_seq = view["failure"]["generated_context"]["focus"]["case_request_seq"]
        .as_u64()
        .unwrap_or(seq);
    if let Some(owner) = progress
        .and_then(|p| p.owner.as_ref())
        .filter(|o| o.seq == repair_seq)
        && let Some(request) = owner.case_request_seq
    {
        view["failure"]["queries"]["case"] = json!([
            "sequences",
            "--case-request-seq",
            request.to_string(),
            "--recording-run-id",
            view["recording_id"]
        ]);
    }
}

pub(super) fn worker_guide(id: &str, group: &str) -> Value {
    json!({
        "sequences":["sequences","--assignment-id",id],
        "verify":"Follow task.next_cases until absent. Merge slices by request_seq. Use task.guide.findings when present. Follow next and group assigned locations by producer. Use failure.queries for the blocker. Compare owner, operation, rejection and order first. On each arrival, comparison covers failed checks and byte_changes suggests related positions to inspect. Inspect the rest of each limited response and follow the Case or task through post-response work. Fix related branches together.",
        "diagnosis":"references/api-implementer-diagnosis.md",
        "generated_inputs":"Run task.guide.inputs when present for your assigned draws. See references/generated-inputs.md. Trace the first differing field back to its producer. For a generated_context failure check focus and kind. Only unconsumed makes other_sites separate failures. For a request mismatch, request_context.generated_inputs gives recent sites. Compare owner, format and draw order. Only evidence_seq numbers belong to the traffic timeline. Instrument omitted Source inputs for future captures. Compare derived values exactly.",
        "deliver":"Return receipt files to the coordinator. Use confirmed for unchanged sequences, fixes for tested commits, or a rule plan for proven value semantics. Keep private recording corrections local. Cover every member before or with its Case request.",
        "confirmed":{"kind":"confirmed","assignment_id":id,"group":group,"format":"matches","sequences_file":"<matched-seqs.txt>"},
        "fixes":{"kind":"fixes","fixes":[{"group":group,"assignment_id":id,"sequences_file":"<repaired-seqs.txt>","commit":"<full-commit>","checks":["<focused test and result>"]}]},
        "reference":"references/api-implementer-delivery.md"
    })
}
