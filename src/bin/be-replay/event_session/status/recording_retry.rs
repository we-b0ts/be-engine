//! Reverify a reported gap after a recording-local scheduling change.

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
    let workflow = &round.workflow;
    if !workflow.timer_plan_retry_frontier(failed, seq)
        || !workflow.recording_schedule_retry_covers_batch(failed, Some(seq))
    {
        return Ok(None);
    }
    let (reason, summary) = if timer_plan_changed(repo, round, failed)? {
        if !execution_identity::configuration_only_between(&repo.root, commit, &repo.head)? {
            return Ok(None);
        }
        (
            "timer_plan_changed",
            "Verify the reported gap with the changed recording timer plan.",
        )
    } else if commit == repo.head
        && workflow.reported_frontier_gap(failed, seq)
        && let Some(inputs) = failed.target_inputs.as_deref()
        && execution_identity::only_session_dispatch_changed(&repo.root, &failed.report, inputs)?
    {
        (
            "primary_dispatch_plan_changed",
            "Verify the reported gap with the changed primary dispatch plan.",
        )
    } else {
        return Ok(None);
    };
    Ok(Some(json!({
        "kind":"advance_required", "command":["run"], "summary":summary,
        "details":{"reason":reason,"seq":seq,"target_commit":repo.head}
    })))
}
