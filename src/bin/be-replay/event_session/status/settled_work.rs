//! Reuse settled delegation without reopening sequence inventories.

use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use traffic_e2e::{
    E2eEventSessionResult, E2eEventSessionState, E2eEventSessionStatus, build_info,
    execution_identity,
    replay::report::writer::{policy_inference_path, policy_inference_preview_path},
};

use super::{
    Repository, Round, mismatch_sequence,
    recording_retry::{engine_change_allows_retry, result_stamp},
};
use crate::{
    event_session::{policy_review::REVIEWED_POLICY_PATH, timer_review},
    handoff::coordinator::WorkIntent,
    round::SnapshotStamp,
};

#[derive(Deserialize, Serialize)]
pub(crate) struct SettledWorkStatus {
    target_commit: String,
    engine_revision: String,
    attempt: Attempt,
    intent: WorkIntent,
}

#[derive(Deserialize, Serialize)]
enum Attempt {
    NotStarted,
    Interrupted(String),
    Failed(Box<FailureInputs>),
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
struct FailureInputs {
    attempt_id: String,
    result: SnapshotStamp,
    timer_plan: TimerPlanStamps,
    clean_target: Option<bool>,
    evidence: EvidenceStamps,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
struct TimerPlanStamps {
    plan_path: PathBuf,
    plan: Option<SnapshotStamp>,
    corrections: Option<SnapshotStamp>,
    policy: Option<SnapshotStamp>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
struct EvidenceStamps {
    policy: Option<SnapshotStamp>,
    policy_preview: Option<SnapshotStamp>,
    policy_ledger: Option<SnapshotStamp>,
    timers: Option<SnapshotStamp>,
    timer_journal: Option<SnapshotStamp>,
}

impl SettledWorkStatus {
    pub(super) fn capture(
        repo: &Repository,
        round: &Round,
        status: &E2eEventSessionStatus,
        raw: &Value,
    ) -> Result<Option<Self>> {
        let Some(intent) = WorkIntent::from_workflow(raw) else {
            return Ok(None);
        };
        if super::super::workflow::needs_round_sync(round, status, &repo.head) {
            return Ok(None);
        }
        let attempt = match (status.state, status.attempt.as_ref()) {
            (E2eEventSessionState::NotStarted, None) => Attempt::NotStarted,
            (E2eEventSessionState::Interrupted, Some(attempt)) => {
                Attempt::Interrupted(attempt.attempt_id.clone())
            }
            (E2eEventSessionState::Failed, Some(failed)) => {
                let Some(seq) = mismatch_sequence(failed) else {
                    return Ok(None);
                };
                if failed.target_commit.as_deref() != Some(repo.head.as_str())
                    || round.workflow.has_diagnostic_retry(failed, seq, &repo.head)
                {
                    return Ok(None);
                }
                // Checkout cleanliness gates admission only if a recorded
                // timer or engine correction offers another retry.
                let check_checkout = engine_change_allows_retry(repo, round, failed, seq)?
                    || execution_identity::session_timer_plan_fingerprint(
                        &repo.root,
                        &round.recording_id,
                    )? != failed.timer_plan_fingerprint;
                let Some(inputs) =
                    FailureInputs::read(repo, &round.recording_id, failed, check_checkout)?
                else {
                    return Ok(None);
                };
                Attempt::Failed(Box::new(inputs))
            }
            _ => return Ok(None),
        };
        Ok(Some(Self {
            target_commit: repo.head.clone(),
            engine_revision: build_info::ENGINE_FINGERPRINT.to_owned(),
            attempt,
            intent,
        }))
    }

    pub(super) fn intent(
        &self,
        repo: &Repository,
        recording_id: &str,
        status: &E2eEventSessionStatus,
    ) -> Result<Option<&WorkIntent>> {
        if self.engine_revision != build_info::ENGINE_FINGERPRINT || self.target_commit != repo.head
        {
            return Ok(None);
        }
        let current = match (&self.attempt, status.state, status.attempt.as_ref()) {
            (Attempt::NotStarted, E2eEventSessionState::NotStarted, None) => true,
            (Attempt::Interrupted(id), E2eEventSessionState::Interrupted, Some(attempt)) => {
                id == &attempt.attempt_id
            }
            (Attempt::Failed(inputs), E2eEventSessionState::Failed, Some(failed))
                if inputs.attempt_id == failed.attempt_id =>
            {
                FailureInputs::read(repo, recording_id, failed, inputs.clean_target.is_some())?
                    .as_ref()
                    == Some(inputs.as_ref())
            }
            _ => false,
        };
        Ok(current.then_some(&self.intent))
    }
}

impl FailureInputs {
    fn read(
        repo: &Repository,
        recording_id: &str,
        failed: &E2eEventSessionResult,
        check_checkout: bool,
    ) -> Result<Option<Self>> {
        // A changed Target or dispatch plan can make workflow decisions
        // depend on the full working-tree input fingerprint.
        if failed.target_commit.as_deref() != Some(repo.head.as_str())
            || execution_identity::session_dispatch_changed(&repo.root, &failed.report)?
        {
            return Ok(None);
        }
        let Some(result) = result_stamp(failed)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            attempt_id: failed.attempt_id.clone(),
            result,
            timer_plan: TimerPlanStamps::read(&repo.root, recording_id)?,
            clean_target: check_checkout
                .then(|| execution_identity::matches_revision(&repo.root, &repo.head))
                .transpose()?,
            evidence: EvidenceStamps {
                policy: SnapshotStamp::read_artifact(&policy_inference_path(&failed.report))?,
                policy_preview: SnapshotStamp::read_artifact(&policy_inference_preview_path(
                    &failed.report,
                ))?,
                policy_ledger: SnapshotStamp::read_artifact(&repo.root.join(REVIEWED_POLICY_PATH))?,
                timers: SnapshotStamp::read_artifact(
                    &failed.report.with_file_name(timer_review::FROZEN),
                )?,
                timer_journal: SnapshotStamp::read_artifact(
                    &failed.report.with_file_name(timer_review::JOURNAL),
                )?,
            },
        }))
    }
}

impl TimerPlanStamps {
    fn read(root: &Path, recording_id: &str) -> Result<Self> {
        let [plan_path, corrections, policy] =
            execution_identity::session_timer_plan_paths(root, recording_id)?;
        Ok(Self {
            plan: SnapshotStamp::read(&plan_path)?,
            plan_path,
            corrections: SnapshotStamp::read(&corrections)?,
            policy: SnapshotStamp::read(&policy)?,
        })
    }
}
