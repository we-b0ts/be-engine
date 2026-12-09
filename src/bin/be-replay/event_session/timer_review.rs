//! Review timer occurrences implicated by the first Replay mismatch.
mod corrections;
pub(super) mod delivery;

use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{BufRead, BufReader, ErrorKind},
    os::unix::fs::DirBuilderExt,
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
    #[serde(default)]
    attempt_id: String,
    configuration: Option<String>,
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
    attempt_id: String,
    configuration: Option<String>,
    occurrences: BTreeSet<Occurrence>,
    pub(super) details: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
struct Occurrence {
    site: String,
    stream: String,
    occurrence: u64,
}

#[derive(Deserialize, Serialize)]
struct RecentWake {
    #[serde(flatten)]
    identity: Occurrence,
    registered_seq: Option<u64>,
    planned_seq: Option<u64>,
    wake_seq: u64,
    wake_offset_micros: u64,
    stalled_request_micros: Option<u64>,
}

#[derive(Deserialize)]
struct FrozenPlan {
    #[serde(default)]
    learned: Vec<Value>,
    #[serde(default)]
    inferred: Vec<Value>,
}

pub(super) fn reviewed_retry(
    root: &Path,
    round: &Round,
    attempt: &E2eEventSessionResult,
) -> Result<bool> {
    let Some(review) = &round.workflow.timer_review else {
        return Ok(false);
    };
    Ok(!round.workflow.policy_repairs_pending()
        && !round.workflow.policy_checks_pending()
        && review.accepted_corrections(root, &round.recording_id, attempt)?)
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

fn related_decisions(reports: &Path, occurrences: &BTreeSet<Occurrence>) -> Result<Vec<Value>> {
    let plan: FrozenPlan =
        serde_json::from_reader(BufReader::new(File::open(reports.join(FROZEN))?))
            .context("read frozen timer plan")?;
    let mut decisions = Vec::new();
    let mut observe = |row: Value| -> Result<()> {
        let identity = Occurrence::deserialize(&row).context("read timer occurrence identity")?;
        if occurrences.contains(&identity) && !decisions.contains(&row) {
            decisions.push(row);
        }
        Ok(())
    };
    for row in plan.learned.into_iter().chain(plan.inferred) {
        observe(row)?;
    }
    match File::open(reports.join(JOURNAL)) {
        Ok(file) => {
            for line in BufReader::new(file).lines() {
                observe(serde_json::from_str(&line?).context("read finalized timer decision")?)?;
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(decisions)
}

impl Pending {
    pub(super) fn load(
        root: &Path,
        round: &Round,
        attempt: &E2eEventSessionResult,
        seq: Option<u64>,
        live: bool,
    ) -> Result<Option<Self>> {
        let Some(through_seq) = seq.filter(|_| !live && !attempt.passed) else {
            return Ok(None);
        };
        if round.workflow.timer_review.as_ref().is_some_and(|review| {
            review.through_seq == through_seq
                && (review.attempt_id == attempt.attempt_id
                    || review.corrected_this_attempt(attempt))
        }) {
            return Ok(None);
        }
        let mut wakes = Vec::new();
        if let Some(failure) = &attempt.events.failure {
            for kind in ["optimistic_timer_wakes", "planned_timer_wakes"] {
                if let Some(rows) = failure.get(kind) {
                    wakes.extend(Vec::<RecentWake>::deserialize(rows)?);
                }
            }
        }
        wakes.retain(|wake| {
            wake.wake_seq == through_seq
                || (wake.wake_seq < through_seq && wake.stalled_request_micros.is_some())
        });
        if wakes.is_empty() {
            return Ok(None);
        }
        let Some(reports) = registered_reports(root, attempt)? else {
            return Ok(None);
        };
        if !reports.join(FROZEN).try_exists()? {
            return Ok(None);
        }
        let occurrences = wakes.iter().map(|wake| wake.identity.clone()).collect();
        let decisions = related_decisions(&reports, &occurrences)?;
        let configuration = attempt.timer_plan_fingerprint.clone();
        let evidence = digest(&(
            "timer-failure/v1",
            &round.recording_identity,
            &attempt.attempt_id,
            through_seq,
            &configuration,
            &wakes,
            &decisions,
        ))?;
        let record_dir = delivery::directory(root, &round.recording_id)?;
        let dir = record_dir.join("reviews");
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&dir)?;
        let changes = artifact(&dir, &evidence, "changes")?;
        publish(&changes, &decisions)?;
        Ok(Some(Self {
            through_seq,
            attempt_id: attempt.attempt_id.clone(),
            configuration,
            occurrences,
            details: json!({
                "through_seq":through_seq,
                "nearby_wakes":wakes,
                "frozen_plan":reports.join(FROZEN), "inferred_decisions":reports.join(JOURNAL),
                "recording_id":round.recording_id, "corrections_file":record_dir.join("reviewed.yaml"),
                "inferred_plan":record_dir.join("inferred.json"),
                "related_decisions":decisions.len(), "changes_file":changes, "evidence":evidence
            }),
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
            PolicyDisposition::Approved { .. } => None,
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
                through_seq: self.through_seq,
                evidence: submission.evidence,
                attempt_id: self.attempt_id,
                configuration: self.configuration,
                assessment: submission.assessment,
                disposition: submission.disposition,
                delivery: None,
            },
            finding,
        ))
    }
}
