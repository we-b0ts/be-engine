//! Admit a repeat of an intermittent failure using an independent Replay.

use std::{fs::OpenOptions, io::Read, os::unix::fs::OpenOptionsExt, path::Path};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use traffic_e2e::{
    E2eEventSessionResult, E2eEventSessionState,
    e2e_run::{E2eEventSessionTimerPlan, event_session_report},
    policy_evidence, status_e2e_event_session,
};
use uuid::Uuid;

use super::{Workflow, attempt_uuid, validate_checks};

const MAX_FROZEN_PLAN_BYTES: u64 = 64 * 1024 * 1024;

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    frozen_timer_plan: Option<String>,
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
        let diagnostic_report = event_session_report(
            root,
            &failed.recording_root,
            &report.diagnostic_run_key,
            report.diagnostic_attempt_id,
        )?;
        let frozen_timer_plan = Some(policy_evidence::digest(&read_frozen_timer_plan(
            &diagnostic_report,
        )?));
        if let Some(retry) = self
            .replay_retry
            .as_ref()
            .filter(|retry| retry.diagnostic_attempt == report.diagnostic_attempt_id)
        {
            ensure!(
                retry.failed_attempt == report.attempt_id,
                "this diagnostic attempt was already used to retry another failure"
            );
            ensure!(
                retry.diagnostic_run_key == report.diagnostic_run_key
                    && (retry.frozen_timer_plan.is_none()
                        || retry.frozen_timer_plan == frozen_timer_plan),
                "diagnostic Replay inputs changed after the retry receipt was accepted"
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
            frozen_timer_plan,
            group: report.group,
            seq,
            checks: report.checks,
        });
        Ok(())
    }

    pub(crate) fn diagnostic_timer_plan(
        &self,
        root: &Path,
        recording_root: &Path,
    ) -> Result<E2eEventSessionTimerPlan> {
        let retry = self
            .replay_retry
            .as_ref()
            .context("missing diagnostic retry")?;
        let report = event_session_report(
            root,
            recording_root,
            &retry.diagnostic_run_key,
            retry.diagnostic_attempt,
        )?;
        let frozen = read_frozen_timer_plan(&report)?;
        ensure!(
            retry
                .frozen_timer_plan
                .as_ref()
                .is_none_or(|digest| *digest == policy_evidence::digest(&frozen)),
            "diagnostic Replay timer plan changed after the retry receipt was accepted"
        );
        Ok(E2eEventSessionTimerPlan {
            configured_fingerprint: retry.timer_plan.clone(),
            frozen,
        })
    }

    pub fn diagnostic_retry_ready(
        &self,
        failed: &E2eEventSessionResult,
        seq: u64,
        candidate: &str,
        inputs: impl FnOnce() -> Result<(Option<String>, String)>,
    ) -> Result<bool> {
        let Some(retry) = self.diagnostic_retry_for(failed, seq, candidate) else {
            return Ok(false);
        };
        let (timer_plan, target_inputs) = inputs()?;
        Ok(retry.timer_plan == timer_plan && retry.target_inputs == target_inputs)
    }

    pub(crate) fn has_diagnostic_retry(
        &self,
        failed: &E2eEventSessionResult,
        seq: u64,
        candidate: &str,
    ) -> bool {
        self.diagnostic_retry_for(failed, seq, candidate).is_some()
    }

    fn diagnostic_retry_for(
        &self,
        failed: &E2eEventSessionResult,
        seq: u64,
        candidate: &str,
    ) -> Option<&ReplayRetry> {
        self.replay_retry.as_ref().filter(|retry| {
            Some(retry.failed_attempt) == failed.attempt_id.parse().ok()
                && retry.seq == seq
                && retry.target_commit == candidate
        })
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
            && attempt.timer_plan_fingerprint == retry.timer_plan
            && retry.frozen_timer_plan.as_ref().is_none_or(|digest| {
                read_frozen_timer_plan(&attempt.report)
                    .is_ok_and(|frozen| *digest == policy_evidence::digest(&frozen))
            }))
        .then(|| (retry.seq, retry.group.clone()))
    }
}

fn read_frozen_timer_plan(report: &Path) -> Result<Vec<u8>> {
    let path = report.with_file_name(crate::event_session::timer_review::FROZEN);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .with_context(|| format!("open frozen Replay timer plan {}", path.display()))?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= MAX_FROZEN_PLAN_BYTES,
        "invalid frozen Replay timer plan {}",
        path.display()
    );
    let mut bytes = Vec::new();
    file.take(MAX_FROZEN_PLAN_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_FROZEN_PLAN_BYTES,
        "frozen Replay timer plan is too large"
    );
    Ok(bytes)
}
