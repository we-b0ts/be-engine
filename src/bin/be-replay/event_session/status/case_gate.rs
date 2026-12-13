//! Admit a normal retry after Case deliveries and a fresh engine once.

use std::collections::BTreeSet;

use crate::round::EngineRetryBlocker;

use super::{
    AttemptAction, E2eEventSessionResult, E2eEventSessionState, Repository, Round, Value, json,
    mismatch_sequence,
};

pub(super) fn frontier(
    round: &Round,
    state: E2eEventSessionState,
    attempt: &E2eEventSessionResult,
) -> Option<u64> {
    if state == E2eEventSessionState::Failed
        && !round.workflow.case_batch_active()
        && let Some(deferred) = attempt.events.first_deferred_sequence()
        && round.workflow.reported_gap_on_attempt(attempt, deferred)
    {
        return Some(deferred);
    }
    mismatch_sequence(attempt)
}

pub(super) fn engine_retry(
    repo: &Repository,
    round: &Round,
    state: E2eEventSessionState,
    attempt: Option<&E2eEventSessionResult>,
    pending: usize,
) -> Option<AttemptAction> {
    use E2eEventSessionState::{Failed, Interrupted};
    let attempt = attempt?;
    if pending == 0
        || !matches!(state, Failed | Interrupted)
        || round.ungrouped_apis() > 0
        || !round.fresh_engine_for_case_batch(repo, attempt)
    {
        return None;
    }
    let mut output = engine_retry_action(&repo.head, None);
    output["details"]["pending_case_deliveries"] = json!(pending);
    Some(AttemptAction {
        state: json!(state),
        output: round.workflow.prioritize_worker_action(output, state),
        task: None,
    })
}

pub(super) fn hold_run(
    round: &Round,
    state: E2eEventSessionState,
    attempt: Option<&E2eEventSessionResult>,
    mut result: AttemptAction,
    pending: &BTreeSet<u64>,
) -> AttemptAction {
    if pending.is_empty() {
        return result;
    }
    let verified_frontier = matches!(
        result.output["details"]["reason"].as_str(),
        Some(
            "diagnostic_prefix_verified"
                | "reviewed_timer_corrections"
                | "reviewed_request_policy_changed"
        )
    ) && attempt
        .and_then(mismatch_sequence)
        .is_some_and(|seq| pending.len() == 1 && pending.contains(&seq));
    if verified_frontier {
        return result;
    }
    if matches!(
        result.output["kind"].as_str(),
        Some("advance_required" | "complete")
    ) || result.state == "pre_final"
    {
        let mut output = round.workflow.implementation_action();
        output["details"]["pending_case_deliveries"] = json!(pending.len());
        result.output = round.workflow.prioritize_worker_action(output, state);
        result.task = None;
    }
    if result.task.as_ref().is_some_and(|task| !task.is_grouping()) {
        result.output["details"]["task"]["prefer_case_workers"] = json!(true);
    }
    result
}

pub(super) fn engine_retry_action(
    target_commit: &str,
    pending_engine_gaps: Option<usize>,
) -> Value {
    let mut action = json!({
        "kind":"advance_required",
        "summary":"Replay the current Target HEAD once with the updated engine.",
        "details":{"reason":"engine_changed", "target_commit":target_commit},
        "command":["run"]
    });
    if let Some(count) = pending_engine_gaps {
        action["details"]["pending_engine_gaps"] = json!(count);
    }
    action
}

pub(super) fn blocked_engine_replay(
    repo: &Repository,
    mut action: Value,
    blocker: Option<EngineRetryBlocker>,
) -> Value {
    use EngineRetryBlocker::*;

    let (kind, summary) = match blocker {
        Some(CurrentEngine | EngineAlreadyTried) => (
            "engine_update_required",
            "Follow up on the engine failure and install the revision that addresses it.",
        ),
        Some(TargetRevisionChanged) => (
            "setup_required",
            "Resolve the Target revision change before retrying this engine failure.",
        ),
        Some(MissingAttemptIdentity) => (
            "setup_required",
            "Resolve the missing engine or Target revision in the failed attempt.",
        ),
        Some(RegisteredCandidate) => (
            "setup_required",
            "Verify the registered Target candidate before retrying this engine failure.",
        ),
        None => (
            "setup_required",
            "Finish the pending Case and task deliveries before replaying the reported engine gap.",
        ),
    };
    action["kind"] = json!(kind);
    action["summary"] = json!(summary);
    action["details"]["retry_blocked_by"] =
        blocker.map_or_else(|| json!("pending_window_work"), |blocker| json!(blocker));
    if matches!(blocker, Some(TargetRevisionChanged)) {
        action["details"]["head"] = json!(repo.head);
    }
    action
}
