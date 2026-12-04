//! Bind the integrator's final review to the checked Target candidate.
use std::{fs, path::Path};

use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::json;
use traffic_e2e::{E2eEventSessionResult, E2eEventSessionState, execution_identity};
use traffic_rewrite_review::{
    candidate, evidence, final_inputs,
    model::{ReviewEvidence, ReviewStatus},
    quality::{self, QualityReport, QualityReportMethods},
    scan, source_diff,
};

use crate::{
    handoff::{Registration, Task, is_ancestor},
    print_json,
    round::{Recording, Repository, Round},
};

use super::{admission::CurrentAttempt, workflow};

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Review the committed candidate and record the integrator's successful quality check.
    Check {
        #[arg(long)]
        task_id: String,
        #[arg(long)]
        agent_handle: String,
        /// The configured quality tool already run by the integrator.
        #[arg(long)]
        quality_check: String,
        /// Optional Source review evidence for the reported findings.
        #[arg(long)]
        evidence: Option<std::path::PathBuf>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Delivery {
    pub(crate) task_id: String,
    agent_handle: String,
    commit: String,
}

impl Delivery {
    pub fn binding(&self) -> Registration {
        Registration {
            task_id: self.task_id.clone(),
            agent_handle: self.agent_handle.clone(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Review {
    delivery: Delivery,
    candidate: Candidate,
    quality: QualityReport,
    accepted: bool,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Candidate {
    inputs: String,
    build_inputs: String,
    scan_base: String,
    quality_check: String,
}

impl Candidate {
    fn read(repo: &Repository) -> Result<Self> {
        Self::with_inputs(
            repo,
            execution_identity::repository_fingerprint(&repo.root)?,
        )
    }

    fn with_inputs(repo: &Repository, inputs: String) -> Result<Self> {
        Ok(Self {
            inputs,
            build_inputs: final_inputs::fingerprint(&repo.root)?,
            scan_base: candidate::scan_base(&repo.root, &repo.pr_base)?,
            quality_check: repo.quality_check.clone(),
        })
    }
}

impl Review {
    pub fn accepted(&self, delivery: &Delivery) -> bool {
        self.accepted && &self.delivery == delivery
    }

    pub fn accept(&mut self, root: &Path, head: &str, delivery: &Delivery) -> Result<()> {
        ensure!(
            &self.delivery == delivery && self.delivery.commit == head,
            "pre-final receipt must name the checked candidate at the current HEAD"
        );
        final_inputs::ensure_candidate_committed(root)?;
        ensure!(
            self.candidate.inputs == execution_identity::repository_fingerprint(root)?
                && self.candidate.build_inputs == final_inputs::fingerprint(root)?,
            "Run review check again for the updated Target inputs"
        );
        self.accepted = true;
        Ok(())
    }

    fn covers(&self, repo: &Repository, verified_inputs: &str) -> Result<bool> {
        Ok(self.accepted
            && self
                .quality
                .ensure_pre_revalidation(&repo.quality_check)
                .is_ok()
            && execution_identity::delivery_records_only_between(
                &repo.root,
                &self.delivery.commit,
                &repo.head,
            )?
            && self.candidate == Candidate::with_inputs(repo, verified_inputs.to_owned())?)
    }
}

pub(super) fn task(repo: &Repository, round: &Round, attempt: &E2eEventSessionResult) -> Task {
    Task::pre_final(
        &round.run_key,
        &attempt.attempt_id,
        attempt.target_commit.as_deref(),
        &repo.quality_check,
    )
}

pub(super) fn active_task(
    repo: &Repository,
    round: &Round,
    attempt: &E2eEventSessionResult,
) -> Option<Task> {
    let task = task(repo, round, attempt);
    round.workflow.task_registered(&task).then_some(task)
}

pub(super) fn same_replay_revision(
    repo: &Repository,
    attempt: &E2eEventSessionResult,
) -> Result<bool> {
    let Some(commit) = attempt.target_commit.as_deref() else {
        return Ok(false);
    };
    execution_identity::delivery_records_only_between(&repo.root, commit, &repo.head)
}

pub(super) fn action(
    repo: &Repository,
    round: &Round,
    attempt: &E2eEventSessionResult,
) -> Result<super::status::AttemptAction> {
    if let Some(review) = &round.workflow.pre_final
        && let Some(inputs) = &attempt.target_inputs
        && review.covers(repo, inputs)?
    {
        let pending = super::progress_delivery::pending_action(repo, round, attempt)?;
        let (state, output) = if let Some(action) = pending {
            ("finalizing", action)
        } else {
            ("complete", json!({"kind":"complete"}))
        };
        return Ok(super::status::AttemptAction {
            state: json!(state),
            output,
            task: None,
        });
    }
    let task = task(repo, round, attempt);
    Ok(super::status::AttemptAction {
        state: json!("pre_final"),
        output: round.workflow.task_action(&task),
        task: Some(task),
    })
}

pub(super) fn run(root: &Path, id: Option<&str>, command: Command, pretty: bool) -> Result<()> {
    let Command::Check {
        task_id,
        agent_handle,
        quality_check,
        evidence: evidence_path,
    } = command;
    let binding = Registration {
        task_id,
        agent_handle,
    };
    let repo = Repository::load(root)?;
    ensure!(
        quality_check == repo.quality_check,
        "run the configured Target quality check ({}) and report its success",
        repo.quality_check
    );
    let _run = repo.lock_replay()?;
    let lock = repo.lock_round_for_update()?;
    let round = workflow::require_round(&repo)?;
    let recording = workflow::round_recording(&repo, &round, id)?;
    require_task(&repo, &round, &recording, &binding)?;
    drop(lock);

    ensure_candidate_committed(&repo)?;
    let candidate = Candidate::read(&repo)?;
    let review_evidence = evidence_path
        .map(|path| -> Result<ReviewEvidence> { Ok(serde_json::from_slice(&fs::read(path)?)?) })
        .transpose()?
        .unwrap_or_default();
    source_diff::ensure_changed_paths_managed(&repo.root, &candidate.scan_base)?;
    let (_, findings) = scan::scan(&repo.root, &candidate.scan_base)?;
    let (mut status, _) = evidence::evaluate(&repo.root, &findings, &review_evidence)?;
    let mut quality_report = None;
    if status == ReviewStatus::Passed {
        let report =
            quality::run_pre_revalidation(&repo.root, &candidate.scan_base, &repo.quality_check)?;
        if report.ensure_pre_revalidation(&repo.quality_check).is_err() {
            status = ReviewStatus::ChangesRequired;
        }
        quality_report = Some(report);
    }
    let mut result =
        json!({"status":status,"commit":repo.head,"findings":findings,"quality":quality_report});
    if status == ReviewStatus::Passed {
        let lock = repo.lock_round_for_update()?;
        let mut round = workflow::require_round(&repo)?;
        let recording = workflow::round_recording(&repo, &round, Some(&recording.id))?;
        require_task(&repo, &round, &recording, &binding)?;
        ensure_candidate_committed(&repo)?;
        ensure!(
            candidate == Candidate::read(&repo)?,
            "Run review check again for the updated Target inputs"
        );
        let delivery = Delivery {
            task_id: binding.task_id,
            agent_handle: binding.agent_handle,
            commit: repo.head.clone(),
        };
        let mut receipt = serde_json::to_value(&delivery)?;
        receipt["kind"] = json!("pre_final");
        result["receipt"] = receipt;
        round.workflow.pre_final = Some(Review {
            delivery,
            candidate,
            quality: quality_report.expect("passed review has a quality report"),
            accepted: false,
        });
        repo.save_round(&lock, round)?;
    }
    print_json(&result, pretty)?;
    ensure!(
        status == ReviewStatus::Passed,
        "Target review checks are pending"
    );
    Ok(())
}

fn ensure_candidate_committed(repo: &Repository) -> Result<()> {
    ensure!(
        super::status::configuration_action(&repo.root)?.is_none(),
        "commit the Target configuration before review check"
    );
    final_inputs::ensure_candidate_committed(&repo.root)
}

fn require_task(
    repo: &Repository,
    round: &Round,
    recording: &Recording,
    binding: &Registration,
) -> Result<()> {
    let attempts = CurrentAttempt::load(repo, round, recording)?;
    ensure!(
        attempts.latest.state == E2eEventSessionState::Passed,
        "pre-final requires a passed Replay"
    );
    let current = attempts.action(repo, round)?;
    let task = current
        .task
        .filter(|task| task.is_pre_final())
        .context("read status for the current pre-final task")?;
    round.workflow.require_task_delivery(&task, binding)?;
    let baseline = attempts
        .latest
        .attempt
        .as_ref()
        .and_then(|attempt| attempt.target_commit.as_deref())
        .context("pre-final requires a verified Target commit")?;
    ensure!(
        is_ancestor(&repo.root, baseline, &repo.head)?,
        "pre-final candidate must descend from the verified Target commit"
    );
    Ok(())
}
