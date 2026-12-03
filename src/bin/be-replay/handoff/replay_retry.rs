//! Admit a repeat of an intermittent failure using an independent Replay.

use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use traffic_e2e::{E2eEventSessionResult, E2eEventSessionState, status_e2e_event_session};
use uuid::Uuid;

use super::{Workflow, attempt_uuid, validate_checks};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RetryReport {
    group: String,
    assignment_id: Uuid,
    attempt_id: Uuid,
    diagnostic_run_key: String,
    diagnostic_attempt_id: Uuid,
    checks: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct ReplayRetry {
    failed_attempt: Uuid,
    diagnostic_attempt: Uuid,
    diagnostic_run_key: String,
    target_commit: String,
    target_inputs: String,
    target_image: String,
    timer_plan: Option<String>,
    group: String,
    seq: u64,
    checks: Vec<String>,
}

impl Workflow {
    pub(super) fn accept_replay_retry(
        &mut self,
        root: &Path,
        failed: &E2eEventSessionResult,
        seq: u64,
        report: RetryReport,
    ) -> Result<()> {
        ensure!(
            self.failure_observed(failed, seq) && attempt_uuid(failed)? == report.attempt_id,
            "diagnostic retry must belong to the current failed attempt"
        );
        ensure!(
            report.diagnostic_run_key != failed.run_key,
            "use an independent diagnostic run key for the retry evidence"
        );
        validate_checks(&report.checks)?;
        self.groups.validate_delivery_sequences(
            &report.group,
            report.assignment_id,
            &[seq].into(),
        )?;
        let witness = status_e2e_event_session(
            root,
            &failed.recording_root,
            Some(&report.diagnostic_run_key),
            Some(report.diagnostic_attempt_id),
        )?;
        ensure!(
            matches!(
                witness.state,
                E2eEventSessionState::Passed | E2eEventSessionState::Failed
            ),
            "finish the diagnostic Replay before reporting it"
        );
        let witness = witness.attempt.context("diagnostic attempt is missing")?;
        let target_commit = failed
            .target_commit
            .as_ref()
            .context("failed attempt has no Target commit")?;
        let target_inputs = failed
            .target_inputs
            .as_ref()
            .context("failed attempt has no Target input identity")?;
        let target_image = failed
            .target_image_id
            .as_ref()
            .context("failed attempt has no Target image")?;
        ensure!(
            witness.engine_revision.is_some()
                && witness.engine_revision == failed.engine_revision
                && witness.target_image_id.as_ref() == Some(target_image)
                && witness.timer_plan_fingerprint == failed.timer_plan_fingerprint
                && witness
                    .target_commit
                    .as_ref()
                    .is_none_or(|commit| commit == target_commit)
                && witness.events.last_sequence.is_some_and(|last| last >= seq),
            "diagnostic Replay must reach the failure on the same engine, Target image and timer plan"
        );
        if let Some(retry) = &self.replay_retry {
            ensure!(
                retry.diagnostic_attempt != report.diagnostic_attempt_id
                    || retry.failed_attempt == report.attempt_id,
                "this diagnostic attempt was already used to retry another failure"
            );
        }
        self.replay_retry = Some(ReplayRetry {
            failed_attempt: report.attempt_id,
            diagnostic_attempt: report.diagnostic_attempt_id,
            diagnostic_run_key: report.diagnostic_run_key,
            target_commit: target_commit.clone(),
            target_inputs: target_inputs.clone(),
            target_image: target_image.clone(),
            timer_plan: failed.timer_plan_fingerprint.clone(),
            group: report.group,
            seq,
            checks: report.checks,
        });
        Ok(())
    }

    pub fn diagnostic_retry_ready(
        &self,
        failed: &E2eEventSessionResult,
        seq: u64,
        candidate: &str,
        inputs: impl FnOnce() -> Result<(Option<String>, String)>,
    ) -> Result<bool> {
        let Some(retry) = self.replay_retry.as_ref().filter(|retry| {
            Some(retry.failed_attempt) == failed.attempt_id.parse().ok()
                && retry.seq == seq
                && retry.target_commit == candidate
        }) else {
            return Ok(false);
        };
        let (timer_plan, target_inputs) = inputs()?;
        Ok(retry.timer_plan == timer_plan && retry.target_inputs == target_inputs)
    }

    pub(super) fn retry_crossed(
        &self,
        attempt: &E2eEventSessionResult,
        through: u64,
    ) -> Option<(u64, String)> {
        let retry = self.replay_retry.as_ref()?;
        (retry.seq <= through
            && Some(retry.failed_attempt) != attempt.attempt_id.parse().ok()
            && attempt.target_commit.as_deref() == Some(&retry.target_commit)
            && attempt.target_inputs.as_deref() == Some(&retry.target_inputs)
            && attempt.target_image_id.as_deref() == Some(&retry.target_image)
            && attempt.timer_plan_fingerprint == retry.timer_plan)
            .then(|| (retry.seq, retry.group.clone()))
    }
}
