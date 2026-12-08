//! Review recording-scoped timer evidence with the first observable mismatch.
mod corrections;
pub(super) mod delivery;

use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{BufRead, BufReader, ErrorKind},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use traffic_e2e::{E2eEventSessionResult, config::edit, policy_evidence};

use super::evidence::registered_reports;
use crate::{
    handoff::{PolicyDisposition, PolicyFinding},
    round::Round,
};

pub(crate) const FROZEN: &str = "replay-timer-plan.json";
pub(super) const JOURNAL: &str = "replay-report-inferred-timers.jsonl";

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Checkpoint {
    through_seq: u64,
    evidence: String,
    known_digest: String,
    configuration: Option<String>,
    /// Retain the analyst's evidence even for an empty runtime journal.
    assessment: String,
    disposition: PolicyDisposition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) delivery: Option<delivery::Delivery>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Submission {
    evidence: String,
    assessment: String,
    disposition: PolicyDisposition,
    recording_id: Option<String>,
    #[serde(default)]
    corrections: Vec<corrections::Correction>,
}

impl Submission {
    pub(super) fn has_corrections(&self) -> bool {
        !self.corrections.is_empty()
    }
}

pub(super) struct Pending {
    through_seq: u64,
    prior_through: u64,
    configuration: Option<String>,
    known_digest: Option<String>,
    mismatched: bool,
    pub(super) details: Value,
}

#[derive(Serialize, Deserialize)]
struct Delta {
    count: usize,
    evidence: String,
    known_digest: String,
}

#[derive(Deserialize)]
struct FrozenPlan {
    #[serde(default)]
    learned: Vec<Value>,
    #[serde(default)]
    inferred: Vec<Value>,
}

fn digest(value: &impl Serialize) -> Result<String> {
    Ok(policy_evidence::digest(&serde_json::to_vec(value)?))
}

fn artifact(dir: &Path, id: &str, name: &str) -> Result<PathBuf> {
    let id = id
        .strip_prefix("sha256:")
        .context("invalid timer review digest")?;
    ensure!(
        id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid timer review digest"
    );
    Ok(dir.join(format!("{id}-{name}.json")))
}

/// Content-addressed files can be published concurrently by status readers.
fn publish(path: &Path, value: &impl Serialize) -> Result<()> {
    match edit::create_atomic(path, &serde_json::to_vec(value)?) {
        Err(_) if path.is_file() => Ok(()),
        result => result,
    }
}

fn file_stamp(path: &Path) -> Result<Option<(u64, i64, i64)>> {
    match fs::symlink_metadata(path) {
        Ok(m) => {
            ensure!(
                m.is_file(),
                "expected regular timer evidence at {}",
                path.display()
            );
            Ok(Some((m.len(), m.mtime(), m.mtime_nsec())))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn known_decisions(dir: &Path, review: Option<&Checkpoint>) -> Result<BTreeSet<String>> {
    match review {
        Some(review) => {
            let path = artifact(dir, &review.known_digest, "known")?;
            Ok(serde_json::from_reader(BufReader::new(
                File::open(&path)
                    .with_context(|| format!("load reviewed timer evidence {}", path.display()))?,
            ))?)
        }
        None => Ok(BTreeSet::new()),
    }
}

fn index(
    reports: &Path,
    dir: &Path,
    stamp: &str,
    prior: Option<&Checkpoint>,
    has_journal: bool,
    review_prefix: bool,
) -> Result<Delta> {
    let memo = artifact(dir, stamp, "index")?;
    if memo.try_exists()? {
        return Ok(serde_json::from_slice(&fs::read(memo)?)?);
    }
    let mut known = known_decisions(dir, prior)?;
    let mut added = Vec::new();
    let mut observe = |mut row: Value| -> Result<()> {
        row.sort_all_objects();
        if known.insert(digest(&row)?) {
            added.push(row);
        }
        Ok(())
    };
    let frozen: Value = serde_json::from_reader(BufReader::new(File::open(reports.join(FROZEN))?))?;
    ensure!(frozen.is_object(), "invalid frozen timer plan");
    let plan: FrozenPlan = serde_json::from_value(frozen).context("invalid frozen timer plan")?;
    for row in plan.learned.into_iter().chain(plan.inferred) {
        observe(row)?;
    }
    if has_journal {
        for line in BufReader::new(File::open(reports.join(JOURNAL))?).lines() {
            observe(serde_json::from_str(&line?).context("read finalized timer decision")?)?;
        }
    }
    // The same observation can move from the journal into the next frozen plan.
    // One identity hash covers both representations. Omitted timers stay reviewed.
    let evidence = digest(&(stamp, &added))?;
    let known_digest = match (added.is_empty(), prior) {
        (true, Some(review)) => review.known_digest.clone(),
        _ => digest(&known)?,
    };
    let delta = Delta {
        count: added.len(),
        evidence,
        known_digest,
    };
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(dir)?;
    if review_prefix || !added.is_empty() {
        publish(&artifact(dir, &delta.evidence, "changes")?, &added)?;
        if prior.is_none_or(|review| review.known_digest != delta.known_digest) {
            publish(&artifact(dir, &delta.known_digest, "known")?, &known)?;
        }
    }
    publish(&memo, &delta)?;
    Ok(delta)
}

impl Pending {
    pub(super) fn load(
        root: &Path,
        round: &Round,
        attempt: &E2eEventSessionResult,
        seq: Option<u64>,
        live: bool,
    ) -> Result<Option<Self>> {
        let Some(through_seq) = seq else {
            return Ok(None);
        };
        let Some(reports) = registered_reports(root, attempt)? else {
            return Ok(None);
        };
        let Some(stamp) = file_stamp(&reports.join(FROZEN))? else {
            return Ok(None);
        };
        let prior = round.workflow.timer_review.as_ref();
        let prior_through = prior.map_or(0, |review| review.through_seq);
        let mismatched = !attempt.passed || attempt.events.first_deferred_sequence().is_some();
        let recheck = mismatched
            && prior.is_some_and(|review| {
                review.through_seq == through_seq && review.corrected_previous_attempt(attempt)
            });
        let review_prefix = mismatched && (through_seq > prior_through || recheck);
        let configuration = attempt.timer_plan_fingerprint.clone();
        // A published correction changes the next attempt's configuration.
        // The current attempt keeps its frozen plan while the window drains.
        let changed_configuration = prior.is_some_and(|review| {
            review.configuration != configuration && !review.corrected_this_attempt(attempt)
        });
        let record_dir = delivery::directory(root, &round.recording_id)?;
        let mut details = json!({
            "through_seq":through_seq, "previously_reviewed_through":prior_through,
            "frozen_plan":reports.join(FROZEN), "inferred_decisions":reports.join(JOURNAL),
            "recording_id":round.recording_id, "corrections_file":record_dir.join("reviewed.yaml"),
            "inferred_plan":record_dir.join("inferred.json"),
        });
        let known_digest = if live {
            if !review_prefix && !changed_configuration {
                return Ok(None);
            }
            None
        } else {
            let journal = file_stamp(&reports.join(JOURNAL))?;
            let cache_key = digest(&(
                round.recording_identity.as_str(),
                &attempt.attempt_id,
                through_seq,
                stamp,
                journal,
                &configuration,
                prior.map(|v| &v.evidence),
            ))?;
            let dir = record_dir.join("reviews");
            let delta = index(
                &reports,
                &dir,
                &cache_key,
                prior,
                journal.is_some(),
                review_prefix || changed_configuration,
            )?;
            if delta.count == 0 && !review_prefix && !changed_configuration {
                return Ok(None);
            }
            details["new_decisions"] = json!(delta.count);
            details["changes_file"] = json!(artifact(&dir, &delta.evidence, "changes")?);
            details["evidence"] = json!(delta.evidence);
            if changed_configuration {
                details["configuration_changed"] = json!(true)
            }
            Some(delta.known_digest)
        };
        Ok(Some(Self {
            known_digest,
            through_seq,
            prior_through,
            configuration,
            mismatched,
            details,
        }))
    }

    fn validate_receipt(&self, submission: &Submission) -> Result<()> {
        ensure!(
            self.details["evidence"].as_str() == Some(submission.evidence.as_str()),
            "timer review evidence changed; inspect current status"
        );
        ensure!(
            (1..=2048).contains(&submission.assessment.trim().len())
                && !submission.assessment.chars().any(char::is_control),
            "timer review needs a concise evidence-backed assessment"
        );
        Ok(())
    }

    pub(super) fn prepare(
        self,
        submission: Submission,
    ) -> Result<(Checkpoint, Option<PolicyFinding>)> {
        self.validate_receipt(&submission)?;
        let finding = match submission.disposition {
            PolicyDisposition::Approved { .. }
                if !self.mismatched
                    || (self.details["new_decisions"] == 0 && !submission.has_corrections()) =>
            {
                None
            }
            _ => Some(PolicyFinding::new(
                digest(&("timer_plan", &submission.evidence))?,
                self.through_seq,
                json!({"kind":"timer_plan","changes_file":self.details["changes_file"]}),
                submission.assessment.clone(),
                submission.disposition.clone(),
            )?),
        };
        Ok((
            Checkpoint {
                through_seq: self.through_seq.max(self.prior_through),
                evidence: submission.evidence,
                known_digest: self
                    .known_digest
                    .context("submit timer review after Replay finalizes")?,
                configuration: self.configuration,
                assessment: submission.assessment,
                disposition: submission.disposition,
                delivery: None,
            },
            finding,
        ))
    }
}
