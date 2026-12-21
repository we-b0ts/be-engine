//! Reverify the current failure after a change to the engine, Target, or plan.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use traffic_e2e::{
    E2eEventSessionResult, E2eEventSessionState, E2eEventSessionStatus, build_info,
    execution_identity,
};

use super::{
    Repository, Round, input_stamps::TimerPlanStamps, mismatch_sequence, timer_plan_changed,
};
use crate::round::SnapshotStamp;

const TARGET_CODE_CHANGED: &str = "target_code_changed";
const TARGET_CODE_SUMMARY: &str = "Verify the current failure with the updated Target code.";

/// A resolved retry decision for an observed failure in this round.
#[derive(Deserialize, Serialize)]
pub(crate) struct TargetRetryStatus {
    attempt_id: String,
    result: SnapshotStamp,
    sequence: u64,
    target_commit: String,
    engine_revision: String,
    #[serde(default)]
    inputs: Option<RetryInputs>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
pub(super) struct RetryInputs {
    repository: execution_identity::RepositoryStatusStamp,
    timer_plan: TimerPlanStamps,
}

impl RetryInputs {
    pub(super) fn observe(
        repo: &Repository,
        round: &Round,
        status: &E2eEventSessionStatus,
    ) -> Result<Option<Self>> {
        let Some((failed, _)) = target_failure(status) else {
            return Ok(None);
        };
        if failed
            .target_commit
            .as_deref()
            .is_none_or(|commit| commit == repo.head)
        {
            return Ok(None);
        }
        Self::read(repo, &round.recording_id)
    }

    fn read(repo: &Repository, recording_id: &str) -> Result<Option<Self>> {
        let Some(repository) = execution_identity::repository_status_stamp(&repo.root)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            repository,
            timer_plan: TimerPlanStamps::read(&repo.root, recording_id)?,
        }))
    }
}

impl TargetRetryStatus {
    pub(super) fn capture(
        repo: &Repository,
        round: &Round,
        status: &E2eEventSessionStatus,
        action: &Value,
        observed: Option<RetryInputs>,
    ) -> Result<Option<Self>> {
        if action["kind"] != "advance_required"
            || action["details"]["reason"] != TARGET_CODE_CHANGED
        {
            return Ok(None);
        }
        let Some((failed, sequence)) = target_failure(status) else {
            return Ok(None);
        };
        let Some(inputs) = observed else {
            return Ok(None);
        };
        // Keep admission authoritative on the first status after each new
        // attempt or workflow change. Only reuse an already synced decision.
        if super::super::workflow::needs_round_sync(round, status, &repo.head) {
            return Ok(None);
        }
        let Some(result) = result_stamp(failed)? else {
            return Ok(None);
        };
        // An input change during the full check must not stamp its decision
        // with the later checkout state.
        if RetryInputs::read(repo, &round.recording_id)?.as_ref() != Some(&inputs) {
            return Ok(None);
        }
        Ok(Some(Self {
            attempt_id: failed.attempt_id.clone(),
            result,
            sequence,
            target_commit: repo.head.clone(),
            engine_revision: build_info::ENGINE_FINGERPRINT.to_owned(),
            inputs: Some(inputs),
        }))
    }

    pub(super) fn action(
        &self,
        repo: &Repository,
        recording_id: &str,
        status: &E2eEventSessionStatus,
    ) -> Result<Option<Value>> {
        if self.engine_revision != build_info::ENGINE_FINGERPRINT || self.target_commit != repo.head
        {
            return Ok(None);
        }
        let Some((failed, sequence)) = target_failure(status) else {
            return Ok(None);
        };
        let Some(inputs) = &self.inputs else {
            return Ok(None);
        };
        // The authoritative decision checked the Target fingerprint and
        // cleanliness. Repeat those checks only after the inputs change.
        if failed.attempt_id != self.attempt_id
            || sequence != self.sequence
            || result_stamp(failed)? != Some(self.result)
            || RetryInputs::read(repo, recording_id)?.as_ref() != Some(inputs)
        {
            return Ok(None);
        }
        Ok(Some(retry_action(
            repo,
            sequence,
            TARGET_CODE_CHANGED,
            TARGET_CODE_SUMMARY,
        )))
    }
}

fn target_failure(status: &E2eEventSessionStatus) -> Option<(&E2eEventSessionResult, u64)> {
    let failed = status.attempt.as_ref()?;
    if status.state != E2eEventSessionState::Failed || failed.target_inputs.is_none() {
        return None;
    }
    Some((failed, mismatch_sequence(failed)?))
}

pub(super) fn result_stamp(failed: &E2eEventSessionResult) -> Result<Option<SnapshotStamp>> {
    SnapshotStamp::read(&failed.progress.with_file_name("event-result.json"))
}

pub(in crate::event_session) fn action(
    repo: &Repository,
    round: &Round,
    failed: &E2eEventSessionResult,
    seq: u64,
) -> Result<Option<Value>> {
    let Some(commit) = failed.target_commit.as_deref() else {
        return Ok(None);
    };
    let workflow = &round.workflow;
    // Once a repair has been submitted, the candidate must still satisfy the
    // integration and window gates even if the Target checkout has advanced.
    if !workflow.failure_observed(failed, seq)
        || workflow.window_changes_ready()
        || workflow.previous_candidate(failed).is_some()
    {
        return Ok(None);
    }
    let changed_revision =
        !execution_identity::configuration_only_between(&repo.root, commit, &repo.head)?;
    // A dirty checkout cannot retry on this revision, regardless of the
    // previous input fingerprint or any recording-local plan changes.
    if changed_revision && !execution_identity::matches_revision(&repo.root, &repo.head)? {
        return Ok(None);
    }
    let code_changed = changed_revision
        && match failed.target_inputs.as_deref() {
            Some(inputs) => execution_identity::repository_fingerprint(&repo.root)? != inputs,
            None => true,
        };
    let (reason, summary) = if code_changed {
        (TARGET_CODE_CHANGED, TARGET_CODE_SUMMARY)
    } else if timer_plan_changed(repo, round, failed)? {
        (
            "timer_plan_changed",
            "Verify the current failure with the changed recording timer plan.",
        )
    } else if execution_identity::added_http_exchange(
        &repo.root,
        &failed.report,
        &round.recording_id,
        seq,
    )? {
        (
            "http_exchange_added",
            "Verify the new derived HTTP exchange before the stalled request.",
        )
    } else if execution_identity::added_mysql_literal(
        &repo.root,
        &failed.report,
        &round.recording_id,
        seq,
    )? {
        (
            "mysql_literal_added",
            "Verify restored binary evidence for the failed MySQL request.",
        )
    } else if execution_identity::added_task_parent(
        &repo.root,
        &failed.report,
        &round.recording_id,
        seq,
    )? {
        (
            "task_parent_added",
            "Verify the restored parent for the failed dependency.",
        )
    } else if let Some(reason) = failed
        .events
        .failure
        .as_ref()
        .and_then(|f| f["reason"].as_str())
        && execution_identity::added_generated_input(
            &repo.root,
            &failed.report,
            &round.recording_id,
            reason,
            seq,
            workflow.case_for_sequence(seq).map(|c| c.request_seq),
        )?
    {
        (
            "generated_input_added",
            "Verify new or reassigned evidence for the missing generated input.",
        )
    } else if let Some(inputs) = failed.target_inputs.as_deref()
        && execution_identity::only_session_dispatch_changed(&repo.root, &failed.report, inputs)?
    {
        (
            "primary_dispatch_plan_changed",
            "Verify the current failure with the changed primary dispatch plan.",
        )
    } else if engine_change_allows_retry(repo, round, failed, seq)? {
        (
            "engine_changed",
            "Verify the observed failure with the updated Replay engine.",
        )
    } else {
        return Ok(None);
    };
    if !changed_revision && !execution_identity::matches_revision(&repo.root, &repo.head)? {
        return Ok(None);
    }
    Ok(Some(retry_action(repo, seq, reason, summary)))
}

pub(super) fn engine_change_allows_retry(
    repo: &Repository,
    round: &Round,
    failed: &E2eEventSessionResult,
    seq: u64,
) -> Result<bool> {
    // Deferred findings were observed during playback and can be reverified
    // early. A stopped mismatch still uses the normal window retry gate.
    Ok((failed.events.first_deferred_sequence() == Some(seq)
        && round.workflow.reported_gap_on_attempt(failed, seq)
        || round
            .workflow
            .engine_retry_covers_prefix_regression(failed, seq))
        && round.engine_retry_available(repo, failed)?)
}

fn retry_action(repo: &Repository, seq: u64, reason: &str, summary: &str) -> Value {
    json!({
        "kind":"advance_required", "command":["run"], "summary":summary,
        "details":{"reason":reason,"seq":seq,"target_commit":repo.head}
    })
}
