//! Keep the latest execution visible while a pre-playback failure retains its original handoff.
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use traffic_e2e::{
    E2eEventSessionPhase, E2eEventSessionResult, E2eEventSessionState, E2eEventSessionStatus,
    build_info, execution_identity, status_e2e_event_session,
};

use super::status::{
    AttemptAction, DIAGNOSTIC_RETRY_REASON, attempt_action, candidate_action, execution_failure,
};
use crate::round::{Recording, Repository, Round};

pub(super) struct CurrentAttempt {
    pub latest: E2eEventSessionStatus,
    prior: Option<E2eEventSessionStatus>,
}

impl CurrentAttempt {
    pub fn load(repo: &Repository, round: &Round, recording: &Recording) -> Result<Self> {
        let read =
            |id| status_e2e_event_session(&repo.root, &recording.root, Some(&round.run_key), id);
        let latest = read(None)?;
        let mut prior = None;
        if execution_failure(&latest).is_some_and(E2eEventSessionResult::failed_before_playback) {
            let identity = latest
                .previous_replay_attempt
                .as_ref()
                .or(latest.previous_attempt.as_ref());
            let id = identity
                .map(|identity| identity.attempt_id.parse())
                .transpose()?
                .or_else(|| round.workflow.active_failure_attempt());
            if let Some(id) = id {
                let previous = read(Some(id))?;
                if execution_failure(&previous).is_none() {
                    prior = Some(previous);
                } else if let Some(business) = round.workflow.active_failure_attempt()
                    && business != id
                {
                    // Legacy pointers could retain only the immediately preceding build.
                    prior = Some(read(Some(business))?);
                }
            }
        }
        Ok(Self { latest, prior })
    }

    pub fn into_handoff(self) -> E2eEventSessionStatus {
        self.prior.unwrap_or(self.latest)
    }

    pub fn handoff(&self) -> &E2eEventSessionStatus {
        self.prior.as_ref().unwrap_or(&self.latest)
    }

    /// A build produced no new observations. A later execution error can still
    /// carry evidence from the part of the recording it exercised.
    pub fn observations(&self) -> &E2eEventSessionStatus {
        if self
            .latest
            .attempt
            .as_ref()
            .is_some_and(E2eEventSessionResult::failed_before_playback)
        {
            self.handoff()
        } else {
            &self.latest
        }
    }

    pub fn require_requested_engine_retry(&self, target_commit: &str) -> Result<()> {
        ensure!(
            matches!(
                self.latest.state,
                E2eEventSessionState::Failed | E2eEventSessionState::Interrupted
            ),
            "an engine retry requires an existing failed or interrupted Replay"
        );
        let attempt = self
            .latest
            .attempt
            .as_ref()
            .context("Replay attempt is missing")?;
        ensure!(
            attempt.target_commit.as_deref() == Some(target_commit),
            "an engine retry requires the same Target commit as the previous attempt"
        );
        let revision = attempt
            .engine_revision
            .as_deref()
            .context("Replay engine revision is missing")?;
        ensure!(
            revision != build_info::ENGINE_FINGERPRINT,
            "this engine already ran the current Target attempt"
        );
        Ok(())
    }

    pub fn action(&self, repo: &Repository, round: &Round) -> Result<AttemptAction> {
        let handoff = self.handoff();
        let setup = execution_failure(&self.latest);
        let mut action = attempt_action(
            repo,
            round,
            handoff.state,
            handoff.attempt.as_ref(),
            setup.filter(|failed| failed.failed_before_playback()),
        )?;
        if let Some(failed) = setup {
            action.state = json!(self.latest.state);
            action.output = self.after_setup_failure(repo, round, failed, action.output)?;
        }
        Ok(action)
    }

    fn after_setup_failure(
        &self,
        repo: &Repository,
        round: &Round,
        failed: &E2eEventSessionResult,
        action: Value,
    ) -> Result<Value> {
        let restore = action["kind"] == "restore_candidate";
        if !(restore
            || replay_allowed(&action)
            || self.prior.is_none() && is_execution_setup(&action))
        {
            return Ok(action);
        }
        let candidate = self
            .prior
            .as_ref()
            .and_then(|s| s.attempt.as_ref())
            .and_then(|a| round.workflow.candidate_commit(a));
        let Some(tried) = failed.target_commit.as_deref() else {
            return Ok(json!({"kind":"setup_required","role":"coordinator",
                "summary":"Recover the Target commit recorded for the failed attempt.",
                "details":{"reason":"missing_attempt_identity","attempt_id":failed.attempt_id}}));
        };
        let build_repair = |from: &str, to: &str| -> Result<bool> {
            Ok(failed.phase == E2eEventSessionPhase::Building
                && failed.failed_before_playback()
                && execution_identity::cargo_lock_repair_between(&repo.root, from, to)?)
        };
        let changed = tried != repo.head;
        let lock_repair = changed && self.prior.is_some() && build_repair(tried, &repo.head)?;
        if restore {
            let Some(commit) = candidate else {
                return Ok(action);
            };
            if (changed && !lock_repair) || (tried != commit && !build_repair(commit, tried)?) {
                return Ok(action);
            }
        } else if changed
            && self.prior.is_some()
            && candidate != Some(repo.head.as_str())
            && !lock_repair
        {
            return Ok(candidate_action(tried, &repo.head));
        }
        if !changed
            && !round
                .workflow
                .coordinator
                .setup_resolved(&failed.attempt_id, &repo.head)
        {
            return Ok(execution_setup(repo, failed));
        }
        if !execution_identity::matches_revision(&repo.root, &repo.head)? {
            return Ok(json!({"kind":"setup_required","role":"coordinator",
                "summary":"Resolve the uncommitted Target changes before verifying this commit.",
                "details":{"reason":"uncommitted_target_changes","target_commit":repo.head}}));
        }
        // The retry still needs the diagnostic's frozen timer inputs after
        // an attempt that failed before playback.
        if action["details"]["reason"] == DIAGNOSTIC_RETRY_REASON {
            return Ok(action);
        }
        let mut details = json!({"reason":"retry_after_setup_repair","target_commit":repo.head});
        if let Some(candidate) = candidate {
            details["candidate_commit"] = json!(candidate);
        }
        Ok(json!({"kind":"advance_required","command":["run"],
            "summary":"Verify the Target after the setup repair.", "details":details}))
    }
}

pub(super) fn is_execution_setup(action: &Value) -> bool {
    action["kind"] == "setup_required"
        && matches!(
            action["details"]["reason"].as_str(),
            Some("target_build_failed" | "replay_execution_error")
        )
}

pub(super) fn execution_setup(repo: &Repository, failed: &E2eEventSessionResult) -> Value {
    let (reason, role, summary) = if failed.phase == E2eEventSessionPhase::Building {
        (
            "target_build_failed",
            "code-integrator",
            "Have the code integrator repair the Target image build using the attempt log.",
        )
    } else {
        (
            "replay_execution_error",
            "coordinator",
            "Resolve the reported Replay execution error using the attempt evidence.",
        )
    };
    let mut details = json!({"reason":reason,"phase":failed.phase,"error":failed.error});
    let log = failed.progress.with_file_name("run.log");
    if log.is_file() {
        details["log"] = json!(log);
    } else {
        details["result"] = json!(failed.progress.with_file_name("event-result.json"));
    }
    json!({"kind":"setup_required","role":role,"summary":summary,"details":details,
        "next":{"when":"setup_repaired","command":["report","--file","<receipt.json>"],
            "receipt":{"kind":"setup_resolved","attempt_id":failed.attempt_id,"target_commit":repo.head}}})
}

pub(super) fn replay_allowed(action: &Value) -> bool {
    action["kind"] == "advance_required"
}
