//! Reverify the current failure after a change to the engine, Target, or plan.

use anyhow::Result;
use serde_json::{Value, json};
use traffic_e2e::{E2eEventSessionResult, execution_identity};

use super::{Repository, Round, timer_plan_changed};

pub(super) fn action(
    repo: &Repository,
    round: &Round,
    failed: &E2eEventSessionResult,
    seq: u64,
) -> Result<Option<Value>> {
    let Some(commit) = failed.target_commit.as_deref() else {
        return Ok(None);
    };
    if !round.workflow.failure_observed(failed, seq) {
        return Ok(None);
    }
    let code_changed =
        !execution_identity::configuration_only_between(&repo.root, commit, &repo.head)?
            && match failed.target_inputs.as_deref() {
                Some(inputs) => execution_identity::repository_fingerprint(&repo.root)? != inputs,
                None => true,
            };
    let (reason, summary) = if code_changed {
        (
            "target_code_changed",
            "Verify the current failure with the updated Target code.",
        )
    } else if timer_plan_changed(repo, round, failed)? {
        (
            "timer_plan_changed",
            "Verify the current failure with the changed recording timer plan.",
        )
    } else if let Some(inputs) = failed.target_inputs.as_deref()
        && execution_identity::only_session_dispatch_changed(&repo.root, &failed.report, inputs)?
    {
        (
            "primary_dispatch_plan_changed",
            "Verify the current failure with the changed primary dispatch plan.",
        )
    } else if (round.workflow.reported_gap_on_attempt(failed, seq)
        || round
            .workflow
            .engine_retry_covers_prefix_regression(failed, seq))
        && round.engine_retry_available(repo, failed)?
    {
        (
            "engine_changed",
            "Verify the observed failure with the updated Replay engine.",
        )
    } else {
        return Ok(None);
    };
    if !execution_identity::matches_revision(&repo.root, &repo.head)? {
        return Ok(None);
    }
    Ok(Some(json!({
        "kind":"advance_required", "command":["run"], "summary":summary,
        "details":{"reason":reason,"seq":seq,"target_commit":repo.head}
    })))
}
