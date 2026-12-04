//! Publish accepted review edits and resume the same receipt across interruptions.
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use traffic_e2e::{
    E2eEventSessionResult, config::edit, execution_identity, policy_evidence, session,
};

use super::{Checkpoint, Pending, Submission, artifact, corrections, digest, publish};
use crate::{
    event_session::policy_review::{PreparedReview, REVIEWED_POLICY_PATH, read_optional},
    handoff::PolicyDisposition,
    round::{Repository, Round, RoundLock},
};

#[derive(Debug, Serialize, Deserialize)]
pub(in crate::event_session) struct Delivery {
    attempt_id: String,
    receipt: String,
    edits_digest: String,
    corrected: bool,
    publishing: bool,
}

#[derive(Serialize, Deserialize)]
pub(in crate::event_session) struct Document {
    original: Option<String>,
    yaml: String,
}

impl Document {
    pub(in crate::event_session) fn new(original: Option<&[u8]>, yaml: String) -> Self {
        Self {
            original: original.map(policy_evidence::digest),
            yaml,
        }
    }

    fn apply(&self, path: &Path) -> Result<()> {
        corrections::check_directory(path)?;
        let actual = read_optional(path, 64 * 1024 * 1024)?;
        if actual.as_deref() == Some(self.yaml.as_bytes()) {
            return Ok(());
        }
        ensure!(
            actual.as_deref().map(policy_evidence::digest) == self.original,
            "review file changed after the analyst submitted the receipt: {}",
            path.display()
        );
        if actual.is_some() {
            edit::write_atomic(path, self.yaml.as_bytes())
        } else {
            edit::create_atomic(path, self.yaml.as_bytes())
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Documents {
    timers: Option<Document>,
    values: Option<Document>,
}

pub(in crate::event_session) fn receipt_digest(bytes: &[u8]) -> Result<String> {
    let mut receipt: Value = serde_json::from_slice(bytes)?;
    receipt.sort_all_objects();
    digest(&receipt)
}

pub(super) fn directory(root: &Path, recording_id: &str) -> Result<PathBuf> {
    ensure!(
        Path::new(recording_id).file_name().and_then(|v| v.to_str()) == Some(recording_id),
        "invalid timer review recording ID"
    );
    Ok(root
        .join(".traffic-e2e/local/timer-plans")
        .join(recording_id))
}

fn verify_sequences(recording: &Path, id: &str, sequences: &BTreeSet<u64>) -> Result<()> {
    let selected: Vec<_> = sequences.iter().copied().collect();
    for chunk in selected.chunks(200) {
        let wanted: BTreeSet<_> = chunk.iter().copied().collect();
        let page = session::events(
            recording,
            session::SessionEventQuery {
                from_sequence: chunk[0],
                after_sequence: 0,
                window_ms: None,
                selected: wanted.clone(),
                limit: chunk.len(),
                payload: false,
                with_push_event: true,
            },
        )?;
        let found: BTreeSet<_> = page
            .events
            .iter()
            .filter_map(|event| event["sequence"].as_u64())
            .collect();
        ensure!(
            page.recording_id == id && found == wanted,
            "timer correction anchors must exist in the selected Source recording"
        );
    }
    Ok(())
}

impl Pending {
    pub(in crate::event_session) fn stage_corrections(
        &mut self,
        root: &Path,
        recording_id: &str,
        attempt: &E2eEventSessionResult,
        submission: &Submission,
        receipt: Option<&str>,
        values: Option<&PreparedReview>,
    ) -> Result<Option<Delivery>> {
        if let Some(id) = &submission.recording_id {
            ensure!(
                id == recording_id,
                "timer correction targets another recording"
            );
        }
        if submission.corrections.is_empty() {
            return Ok(None);
        }
        ensure!(
            submission.recording_id.as_deref() == Some(recording_id),
            "timer corrections require the current recording_id"
        );
        ensure!(
            matches!(submission.disposition, PolicyDisposition::Approved { .. }),
            "submit the approved timer corrections or report the outstanding defect"
        );
        self.validate_receipt(submission)?;
        ensure!(
            execution_identity::session_timer_plan_fingerprint(root, recording_id)?
                == attempt.timer_plan_fingerprint,
            "timer inputs changed since the attempt; review a fresh Replay"
        );
        let dir = directory(root, recording_id)?;
        let frozen = attempt.report.with_file_name(super::FROZEN);
        let journal = attempt.report.with_file_name(super::JOURNAL);
        let patch = corrections::prepare(
            &dir.join("reviewed.yaml"),
            &frozen,
            &journal,
            &submission.corrections,
            |sequences| verify_sequences(&attempt.recording_root, recording_id, sequences),
        )?;
        let changes = Documents {
            timers: patch
                .yaml
                .map(|yaml| Document::new(patch.original.as_deref(), yaml)),
            values: values.and_then(PreparedReview::publication),
        };
        let reviews = dir.join("reviews");
        let known_path = artifact(
            &reviews,
            self.known_digest
                .as_deref()
                .context("timer review requires a finalized attempt")?,
            "known",
        )?;
        let mut known: BTreeSet<String> = serde_json::from_slice(&fs::read(known_path)?)?;
        for mut row in patch.rows {
            row.sort_all_objects();
            known.insert(digest(&row)?);
        }
        let signature = digest(&known)?;
        publish(&artifact(&reviews, &signature, "known")?, &known)?;
        self.known_digest = Some(signature);
        let edits_digest = digest(&changes)?;
        publish(&artifact(&reviews, &edits_digest, "delivery")?, &changes)?;
        Ok(Some(Delivery {
            attempt_id: attempt.attempt_id.clone(),
            receipt: receipt
                .context("timer corrections need a bound receipt")?
                .into(),
            edits_digest,
            corrected: changes.timers.is_some(),
            publishing: true,
        }))
    }
}

impl Checkpoint {
    pub(super) fn corrected_this_attempt(&self, attempt: &E2eEventSessionResult) -> bool {
        self.delivery
            .as_ref()
            .is_some_and(|d| d.corrected && !d.publishing && d.attempt_id == attempt.attempt_id)
    }

    pub(in crate::event_session) fn accepted_corrections(
        &self,
        root: &Path,
        recording_id: &str,
        attempt: &E2eEventSessionResult,
    ) -> Result<bool> {
        if !self.corrected_this_attempt(attempt)
            || self.configuration == attempt.timer_plan_fingerprint
        {
            return Ok(false);
        }
        Ok(
            execution_identity::session_timer_plan_fingerprint(root, recording_id)?
                == self.configuration,
        )
    }

    pub(crate) fn corrected_frontier(&self, seq: u64) -> bool {
        self.through_seq == seq
            && self
                .delivery
                .as_ref()
                .is_some_and(|delivery| delivery.corrected && !delivery.publishing)
    }

    pub(super) fn corrected_previous_attempt(&self, attempt: &E2eEventSessionResult) -> bool {
        self.delivery
            .as_ref()
            .is_some_and(|d| d.corrected && !d.publishing && d.attempt_id != attempt.attempt_id)
            && self.configuration == attempt.timer_plan_fingerprint
    }

    pub(in crate::event_session) fn received(
        &self,
        attempt: Option<&E2eEventSessionResult>,
        receipt: &str,
    ) -> bool {
        self.delivery.as_ref().is_some_and(|d| {
            d.receipt == receipt && attempt.is_some_and(|a| a.attempt_id == d.attempt_id)
        })
    }

    pub(in crate::event_session) fn publishing(&self) -> bool {
        self.delivery.as_ref().is_some_and(|d| d.publishing)
    }

    fn apply(&mut self, root: &Path, recording_id: &str) -> Result<()> {
        let Some(delivery) = self.delivery.as_mut().filter(|d| d.publishing) else {
            return Ok(());
        };
        let directory = directory(root, recording_id)?;
        let path = artifact(
            &directory.join("reviews"),
            &delivery.edits_digest,
            "delivery",
        )?;
        let changes: Documents = serde_json::from_slice(&fs::read(path)?)?;
        ensure!(
            digest(&changes)? == delivery.edits_digest,
            "accepted timer review contents changed"
        );
        if let Some(edit) = changes.timers {
            edit.apply(&directory.join("reviewed.yaml"))?;
        }
        if let Some(edit) = changes.values {
            edit.apply(&root.join(REVIEWED_POLICY_PATH))?;
        }
        self.configuration =
            execution_identity::session_timer_plan_fingerprint(root, recording_id)?;
        delivery.publishing = false;
        Ok(())
    }
}

pub(in crate::event_session) fn finish(
    repo: &Repository,
    lock: &RoundLock,
    mut round: Round,
) -> Result<Round> {
    if let Some(review) = &mut round.workflow.timer_review
        && review.publishing()
    {
        repo.check_checkout(lock)?;
        review.apply(&repo.root, &round.recording_id)?;
        return repo.save_round(lock, round);
    }
    Ok(round)
}
