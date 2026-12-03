//! Bind an implementer's recording-local timer repair to its Replay inputs.

use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use traffic_e2e::{E2eEventSessionResult, dependency_index::recording, execution_identity};
use uuid::Uuid;

use super::{PolicyDisposition, Workflow};

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct TimerPlanFix {
    failed_attempt: String,
    target_commit: String,
    fingerprint: String,
    checks: Vec<String>,
}

impl TimerPlanFix {
    pub(super) fn exercised_by(&self, attempt: &E2eEventSessionResult) -> bool {
        attempt.attempt_id != self.failed_attempt
            && attempt.target_commit.as_deref() == Some(&self.target_commit)
            && attempt.timer_plan_fingerprint.as_deref() == Some(&self.fingerprint)
    }
}

impl Workflow {
    pub(crate) fn accept_timer_plan_fix(
        &mut self,
        root: &Path,
        attempt: &E2eEventSessionResult,
        group: &str,
        assignment_id: Uuid,
        finding_id: &str,
        checks: Vec<String>,
    ) -> Result<()> {
        let finding = self
            .policy_findings
            .open
            .get_mut(finding_id)
            .context("timer plan fix requires an open timer finding")?;
        ensure!(
            finding.is_timer()
                && finding.candidate.is_none()
                && self
                    .failure
                    .as_ref()
                    .is_some_and(|failure| failure.seq == finding.seq)
                && matches!(&finding.disposition, PolicyDisposition::TargetDefect { group: owner, .. } if owner == group)
                && finding
                    .observation
                    .as_ref()
                    .is_some_and(|observation| { observation.attempt_id == attempt.attempt_id }),
            "timer plan fix must cover this group's timer finding for the failed attempt"
        );
        let (_, recording) = recording::manifest(&attempt.recording_root)?;
        let fingerprint =
            execution_identity::session_timer_plan_fingerprint(root, &recording.run_id)?
                .context("publish the recording timer plan before reporting the fix")?;
        ensure!(
            attempt.timer_plan_fingerprint.as_deref() != Some(&fingerprint),
            "the recording timer plan did not change"
        );
        let target_commit = attempt
            .target_commit
            .clone()
            .context("missing Target commit for the timer plan fix")?;
        if finding.timer_plan_fix.as_ref().is_some_and(|fix| {
            fix.failed_attempt == attempt.attempt_id && fix.fingerprint == fingerprint
        }) {
            return Ok(());
        }
        self.groups
            .validate_delivery_sequences(group, assignment_id, &[finding.seq].into())?;
        finding.timer_plan_fix = Some(TimerPlanFix {
            failed_attempt: attempt.attempt_id.clone(),
            target_commit,
            fingerprint,
            checks,
        });
        Ok(())
    }

    pub fn timer_plan_fix_fingerprint(
        &self,
        attempt: &E2eEventSessionResult,
        seq: u64,
    ) -> Option<&str> {
        self.policy_findings.open.values().find_map(|finding| {
            let fix = finding.timer_plan_fix.as_ref()?;
            (seq == finding.seq && fix.failed_attempt == attempt.attempt_id)
                .then_some(fix.fingerprint.as_str())
        })
    }
}
