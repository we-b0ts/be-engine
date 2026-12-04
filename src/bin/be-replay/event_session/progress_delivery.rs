//! Publish and verify the Git-tracked progress of a passed Source session.
use std::{path::Path, process::Command};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use traffic_e2e::{
    E2eEventSessionResult,
    e2e_run::event_session_api_counts,
    session::{self, SESSION_PROGRESS_PATH, SessionProgressPublication},
    verification_progress::{self, VerificationStage},
};

use crate::{
    print_json,
    round::{Repository, Round},
};

use super::{admission::CurrentAttempt, workflow};

pub(super) fn pending_action(
    repo: &Repository,
    round: &Round,
    attempt: &E2eEventSessionResult,
) -> Result<Option<Value>> {
    if attempt.apis.verified > 0 {
        match session::session_progress_publication(&repo.root, &round.recording_id) {
            Ok(SessionProgressPublication::Published) => {}
            Ok(SessionProgressPublication::Missing)
                if event_session_api_counts(attempt)?.is_none() =>
            {
                return Ok(Some(json!({"kind":"advance_required", "command":["run"],
                    "summary":"Recover missing progress evidence from the verified Target.",
                    "details":{"reason":"progress_evidence_missing"}})));
            }
            _ => {
                return Ok(Some(
                    json!({"kind":"publish_progress_required", "command":["publish-progress"],
                        "summary":"Publish the API progress for the passing Replay."}),
                ));
            }
        }
    }
    let git = Command::new("git")
        .arg("--no-optional-locks")
        .arg("-C")
        .arg(&repo.root)
        .args([
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
            "--ignored=matching",
            "--",
            SESSION_PROGRESS_PATH,
        ])
        .output()
        .context("inspect Replay progress in Git")?;
    ensure!(git.status.success(), "read Git status for Replay progress");
    Ok((!git.stdout.is_empty()).then(|| {
        json!({
            "kind":"progress_commit_required", "details":{"files":[SESSION_PROGRESS_PATH]},
            "summary":"Commit the generated Replay progress, then read status."
        })
    }))
}

pub(super) fn publish(root: &Path, id: Option<&str>, pretty: bool) -> Result<()> {
    let repo = Repository::load(root)?;
    let _run = repo.lock_replay()?;
    let lock = repo.lock_round_for_update()?;
    let round = workflow::require_round(&repo)?;
    let recording = workflow::round_recording(&repo, &round, id)?;
    let attempts = CurrentAttempt::load(&repo, &round, &recording)?;
    ensure!(
        attempts.action(&repo, &round)?.output["kind"] == "publish_progress_required",
        "Read status for the current delivery action"
    );
    let attempt = attempts
        .latest
        .attempt
        .context("missing passed Replay attempt")?;
    let published = if let Some(counts) = event_session_api_counts(&attempt)? {
        session::publish_passed_progress(&repo.root, &recording.root, &counts)?
    } else {
        verification_progress::synchronize(
            &repo.root.join(SESSION_PROGRESS_PATH),
            VerificationStage::Progress,
        )?
    };
    repo.check_checkout(&lock)?;
    print_json(
        &json!({"progress_published":published,"next":{"command":["status"]}}),
        pretty,
    )
}
