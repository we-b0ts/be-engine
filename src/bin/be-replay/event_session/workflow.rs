//! Round mutations for Replay, reviewed findings and delivery receipts.
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde_json::json;
use traffic_e2e::{
    E2eEventSessionOptions, E2eEventSessionResult, E2eEventSessionState, E2eEventSessionStatus,
    execution_identity, run_registered_event_session, session, status_e2e_event_session,
};
use uuid::Uuid;

use crate::{
    handoff::{AssignmentDetail, CatalogUpdate, Plan, Receipt, Registration, read_receipt},
    print_json,
    round::{Recording, Repository, Round, RoundLock},
};

use super::policy_review::PendingReview;
use super::status::{
    attempt_action, configuration_action, mismatch_sequence, timer_review_sequence,
};
use super::timer_review::delivery as timer_delivery;

pub(super) async fn replay(
    root: &Path,
    id: Option<&str>,
    user_confirm: bool,
    run_key: Option<String>,
    pretty: bool,
    background: bool,
) -> Result<()> {
    require_committed_configuration(root)?;
    let mut repo = Repository::load(root)?;
    ensure!(
        !repo.on_base() || user_confirm,
        "starting a regression on pr_base requires user approval and `run --user-confirm`"
    );
    let _run = repo.lock_replay()?;
    let lock = repo.lock_round_for_update()?;
    require_committed_configuration(&repo.root)?;
    let mut round = if let Some(id) = id {
        let recording = Recording::load(&repo.root, id)?;
        repo.select_round(&lock, recording, user_confirm, run_key)?
    } else {
        ensure!(
            !user_confirm,
            "select a sealed recording with --recording-run-id; inspect be-replay status"
        );
        let round = repo.read_round()?.context(
            "select a sealed recording with --recording-run-id; inspect be-replay status",
        )?;
        round.validate_run_key(run_key.as_deref())?;
        round
    };
    if round
        .workflow
        .timer_review
        .as_ref()
        .is_some_and(|review| review.publishing())
    {
        round = timer_delivery::finish(&repo, &lock, round)?;
        require_committed_configuration(&repo.root)?;
    }
    let recording = round_recording(&repo, &round, id)?;
    let current = current_attempt(&repo, &round, &recording)?;
    round = sync_round(&repo, &lock, round, &recording, &current)?;
    let action = current_action(&repo, &round, &current)?;
    let kind = action.output["kind"].as_str();
    if action.task.as_ref().is_some_and(|task| task.is_grouping())
        || matches!(kind, Some("dispatch_required" | "worker_status_required"))
        || (current.state == E2eEventSessionState::NotStarted && kind != Some("advance_required"))
    {
        drop(lock);
        if background {
            return print_json(
                &json!({"accepted":false,"recording_id":recording.id,"next":{"command":["status"]}}),
                false,
            );
        }
        return super::status::show(
            root,
            id,
            None,
            None,
            false,
            pretty,
            None,
            std::time::Duration::ZERO,
        )
        .await;
    }
    ensure!(
        current.state != E2eEventSessionState::Running,
        "a Replay is already running; inspect status"
    );
    ensure!(
        action.task.is_none(),
        "complete the current delegated task before Replay; inspect status"
    );
    ensure!(
        !round.workflow.has_policy_findings() || kind == Some("advance_required"),
        "complete the reviewed policy handoff before Replay; inspect status"
    );
    if let Some(candidate) = current
        .attempt
        .as_ref()
        .and_then(|attempt| round.workflow.candidate_commit(attempt))
    {
        let verified_config_only = action.output["details"]["reason"]
            == "reviewed_timer_corrections"
            && execution_identity::configuration_only_between(&repo.root, candidate, &repo.head)?;
        ensure!(
            candidate == repo.head || verified_config_only,
            "restore the registered Target candidate {candidate}"
        );
    }
    if current.state == E2eEventSessionState::Failed
        && current
            .attempt
            .as_ref()
            .and_then(mismatch_sequence)
            .is_some()
    {
        ensure!(
            kind == Some("advance_required"),
            "complete the current handoff before Replay; inspect status"
        );
    }
    repo.check_checkout(&lock)?;
    let options = E2eEventSessionOptions {
        target_root: repo.root.clone(),
        recording_root: recording.root.clone(),
        run_key: Some(round.run_key.clone()),
        expected_target_commit: Some(repo.head.clone()),
    };
    drop(lock);

    let (result, apis) = run_registered_event_session(options, |attempt| {
        if background {
            super::background::registered(&recording.id, attempt)?;
        }
        Ok(())
    })
    .await?;
    let lock = repo.lock_round_for_update()?;
    let round = require_round(&repo)?;
    let current = current_attempt(&repo, &round, &recording)?;
    let round = sync_round(&repo, &lock, round, &recording, &current)?;
    publish_result(&repo, &round, &recording, result, apis, pretty)
}

pub(super) fn switch_recording(root: &Path, id: &str, pretty: bool) -> Result<()> {
    let mut repo = Repository::load(root)?;
    ensure!(
        !repo.on_base(),
        "start a regression from pr_base with run --user-confirm --recording-run-id {id}"
    );
    let _run = repo.lock_replay()?;
    let lock = repo.lock_round_for_update()?;
    let recording = Recording::load(&repo.root, id)?;
    let round = repo.select_round(&lock, recording, false, None)?;
    drop(lock);
    super::status::coordinator_snapshot(&repo, Some(&round.recording_id), AssignmentDetail::Summary)
        .and_then(|value| print_json(&value, pretty))
}

pub(super) fn plan(
    root: &Path,
    id: Option<&str>,
    path: &Path,
    max_implementers: Option<usize>,
    pretty: bool,
) -> Result<()> {
    let raw = fs::read(path)?;
    let plan: Plan = serde_json::from_slice(&raw).context("parse Replay plan")?;
    let receipt = plan
        .timer_review
        .as_ref()
        .filter(|review| review.has_corrections())
        .map(|_| timer_delivery::receipt_digest(&raw))
        .transpose()?;
    let repo = Repository::load(root)?;
    let lock = repo.lock_round_for_update()?;
    let mut round = require_round(&repo)?;
    let recording = round_recording(&repo, &round, id)?;
    round = timer_delivery::finish(&repo, &lock, round)?;
    let current = current_attempt(&repo, &round, &recording)?;
    if let Some(receipt) = &receipt
        && round
            .workflow
            .timer_review
            .as_ref()
            .is_some_and(|review| review.received(current.attempt.as_ref(), receipt))
    {
        return acknowledgement(&recording, pretty);
    }
    require_committed_configuration(&repo.root)?;
    update_round(&repo, &mut round, &recording, &current)?;
    let task = if plan.lookahead.is_some() {
        current.attempt.as_ref().and_then(|attempt| {
            round
                .workflow
                .lookahead_delivery_task(&round.run_key, &attempt.attempt_id)
        })
    } else {
        current_action(&repo, &round, &current)?.task
    }
    .context("no delegated plan is currently required; inspect status")?;
    let binding = Registration {
        task_id: plan.task_id,
        agent_handle: plan.agent_handle,
    };
    round.workflow.require_task_delivery(&task, &binding)?;
    if let Some(max_implementers) = max_implementers {
        round.workflow.set_max_implementers(max_implementers)?;
    }
    if plan.policy_review.is_some() || plan.timer_review.is_some() {
        ensure!(
            task.is_policy_review() && plan.apis.is_none() && plan.lookahead.is_none(),
            "policy review belongs to the current analysis task"
        );
        ensure!(
            matches!(
                current.state,
                E2eEventSessionState::Failed | E2eEventSessionState::Passed
            ),
            "submit reviewed strategies after Replay finalizes"
        );
        let attempt = current
            .attempt
            .as_ref()
            .context("policy review has no Replay attempt")?;
        let pending = PendingReview::load(&repo.root, attempt, false, |key| {
            round.workflow.policy_decided(key)
        })?;
        let mut reviewed = match (pending, plan.policy_review) {
            (Some(pending), Some(submission)) => Some(pending.prepare(&submission)?),
            (None, None) => None,
            _ => anyhow::bail!("supply policy_review for the current pending value strategies"),
        };
        let timers = super::timer_review::Pending::load(
            &repo.root,
            &round,
            attempt,
            timer_review_sequence(attempt),
            false,
        )?;
        let mut correction_delivery = false;
        let timer_finding = match (timers, plan.timer_review) {
            (Some(mut timers), Some(submission)) => {
                let delivery = timers.stage_corrections(
                    &repo.root,
                    &recording.id,
                    attempt,
                    &submission,
                    receipt.as_deref(),
                    reviewed.as_ref(),
                )?;
                correction_delivery = delivery.is_some();
                let (mut checkpoint, finding) = timers.prepare(submission)?;
                checkpoint.delivery = delivery;
                round.workflow.timer_review = Some(checkpoint);
                finding
            }
            (None, None) => None,
            _ => anyhow::bail!("supply timer_review for the current pending timer evidence"),
        };
        if let Some(mut owner) = plan.ownership {
            ensure!(
                round.ungrouped_apis() == 0 && failed_sequence(&current) == Some(owner.seq),
                "ownership must describe the current failed sequence"
            );
            owner.resolve_api(&repo.root)?;
            round.workflow.set_owner(owner, &repo.head)?;
        }
        round.workflow.record_policy_findings(
            &repo.root,
            &repo.head,
            attempt,
            reviewed
                .as_mut()
                .into_iter()
                .flat_map(|v| std::mem::take(&mut v.findings))
                .chain(timer_finding)
                .collect(),
        )?;
        repo.reserve_worktrees(&lock, &mut round)?;
        // Persist repair work before publishing reusable approvals.
        let round = repo.save_round(&lock, round)?;
        repo.check_checkout(&lock)?;
        if correction_delivery {
            timer_delivery::finish(&repo, &lock, round)?;
        } else if let Some(reviewed) = reviewed {
            reviewed.publish(&repo.root)?;
        }
        return acknowledgement(&recording, pretty);
    }
    let catalog = match (plan.apis, plan.ownership, plan.lookahead) {
        (Some(apis), None, None) => {
            ensure!(
                task.is_grouping(),
                "the current delegated task does not request API groupings"
            );
            let inventory = session::recorded_apis(&repo.root, &recording.root)?;
            let catalog = CatalogUpdate::prepare(&repo.root, &inventory, &apis)?;
            round.api_backlog.register_groupings(&apis);
            Some(catalog)
        }
        (None, Some(mut owner), None) => {
            ensure!(
                failed_sequence(&current) == Some(owner.seq),
                "ownership must refer to the current failed sequence"
            );
            let repair_only = match &current.attempt {
                Some(attempt)
                    if task.is_policy_review()
                        && attempt.events.first_deferred_sequence().is_some() =>
                {
                    PendingReview::load(&repo.root, attempt, false, |key| {
                        round.workflow.policy_decided(key)
                    })?
                    .is_none()
                        && super::timer_review::Pending::load(
                            &repo.root,
                            &round,
                            attempt,
                            timer_review_sequence(attempt),
                            false,
                        )?
                        .is_none()
                }
                _ => false,
            };
            ensure!(
                task.is_ownership() || repair_only,
                "the current delegated task does not request standalone event ownership"
            );
            owner.resolve_api(&repo.root)?;
            round.workflow.set_owner(owner, &repo.head)?;
            repo.reserve_worktrees(&lock, &mut round)?;
            None
        }
        (None, None, Some(findings)) => {
            ensure!(
                task.is_lookahead(),
                "the current task does not request lookahead ownership"
            );
            round.workflow.apply_lookahead_findings(
                &repo.root,
                &repo.head,
                path.parent().unwrap_or_else(|| Path::new("")),
                findings,
            )?;
            repo.reserve_worktrees(&lock, &mut round)?;
            None
        }
        _ => anyhow::bail!("supply API groupings, current event ownership, or lookahead findings"),
    };
    // Keep the implementation obligations even if publication is interrupted.
    repo.save_round(&lock, round)?;
    if let Some(catalog) = catalog {
        repo.check_checkout(&lock)?;
        catalog.publish(&repo.root)?;
    }
    acknowledgement(&recording, pretty)
}

pub(super) fn report(root: &Path, id: Option<&str>, path: &Path, pretty: bool) -> Result<()> {
    let submitted = read_receipt(path)?;
    let receipt = match submitted.receipt {
        Receipt::TaskStatus {
            task_id,
            agent_handle,
            state: crate::handoff::coordinator::AgentState::Exited,
            ..
        } => Receipt::TaskDispatch {
            task_id,
            agent_handle,
            state: crate::handoff::DispatchState::Exited,
        },
        receipt => receipt,
    };
    let repo = Repository::load(root)?;
    let _run = receipt
        .is_candidate()
        .then(|| repo.lock_replay())
        .transpose()?;
    let lock = repo.lock_round_for_update()?;
    let mut round = require_round(&repo)?;
    let recording = round_recording(&repo, &round, id)?;
    if let Some((cursor, body, digest)) = &submitted.acknowledgement {
        if round
            .workflow
            .coordinator
            .already_accepted(cursor, digest)?
        {
            return acknowledgement(&recording, pretty);
        }
        round.workflow.coordinator.validate_receipt(cursor, body)?;
    }
    let current = current_attempt(&repo, &round, &recording)?;
    let dispatch = match &receipt {
        Receipt::TaskDispatch { task_id, .. } | Receipt::TaskStatus { task_id, .. } => {
            Some(task_id.as_str())
        }
        _ => None,
    };
    if dispatch.is_some() || receipt.is_candidate() {
        require_committed_configuration(&repo.root)?;
    }
    if receipt.is_candidate() {
        ensure!(
            matches!(
                current.state,
                E2eEventSessionState::Failed | E2eEventSessionState::Passed
            ),
            "publish an integration candidate for the current finished attempt; inspect status"
        );
    }
    if configuration_action(&repo.root)?.is_none() {
        update_round(&repo, &mut round, &recording, &current)?;
    }
    if let Receipt::Confirmed { sequences, .. } = &receipt
        && failed_sequence(&current).is_some_and(|seq| sequences.contains(&seq))
    {
        let attempt = current.attempt.as_ref().context("missing failed attempt")?;
        ensure!(
            round.engine_retry_available(&repo, attempt)?,
            "the current failed sequence requires a repair or an updated engine"
        );
    }
    if receipt.is_candidate() {
        ensure!(
            round.ungrouped_apis() == 0,
            "group the new APIs before publishing a candidate; inspect status"
        );
    }
    let current_task = if let Some(id) = dispatch {
        let lookahead = current
            .attempt
            .as_ref()
            .and_then(|attempt| {
                round
                    .workflow
                    .lookahead_delivery_task(&round.run_key, &attempt.attempt_id)
            })
            .filter(|task| task.id() == id);
        match lookahead {
            Some(task) => Some(task),
            None => current_action(&repo, &round, &current)?.task,
        }
    } else {
        None
    };
    let completed = round.workflow.report(
        &repo.root,
        &repo.head,
        current.attempt.as_ref(),
        failed_sequence(&current),
        current_task.as_ref(),
        receipt,
    )?;
    if let Some((cursor, _, digest)) = submitted.acknowledgement {
        let scope = format!("{}/{}", recording.id, round.run_key);
        round.workflow.coordinator.accept(&scope, cursor, digest);
    }
    round.api_backlog.complete(completed);
    repo.reserve_worktrees(&lock, &mut round)?;
    repo.save_round(&lock, round)?;
    acknowledgement(&recording, pretty)
}

pub(super) fn sequences(
    root: &Path,
    id: Option<&str>,
    assignment_id: Option<Uuid>,
    task_id: Option<&str>,
    scope: Option<&str>,
    after_seq: u64,
    limit: Option<usize>,
) -> Result<()> {
    let repo = Repository::load(root)?;
    let round = require_round(&repo)?;
    ensure!(
        id.is_none_or(|id| id == round.recording_id),
        "select the active recording to query assignments"
    );
    let seqs = if let Some(id) = assignment_id {
        round.workflow.assignment_sequences(id, scope)?
    } else {
        round.workflow.lookahead_task_sequences(
            &round.run_key,
            task_id.context("supply a task or assignment ID")?,
        )?
    };
    let mut out = io::stdout().lock();
    for seq in seqs
        .range((
            std::ops::Bound::Excluded(after_seq),
            std::ops::Bound::Unbounded,
        ))
        .take(limit.unwrap_or(usize::MAX))
    {
        writeln!(out, "{seq}")?;
    }
    Ok(())
}

pub(super) fn needs_round_sync(round: &Round, current: &E2eEventSessionStatus, head: &str) -> bool {
    if current.state == E2eEventSessionState::Running {
        return false;
    }
    round.needs_api_inventory(head)
        || (matches!(
            current.state,
            E2eEventSessionState::Failed | E2eEventSessionState::Passed
        ) && current
            .attempt
            .as_ref()
            .is_some_and(|attempt| round.workflow.policy_findings_need_check(attempt)))
        || (round.ungrouped_apis() == 0
            && ((current.state == E2eEventSessionState::Passed
                && round.workflow.has_lookahead_work())
                || failed_sequence(current).is_some_and(|seq| {
                    current.attempt.as_ref().is_some_and(|attempt| {
                        !round.workflow.failure_observed(attempt, seq)
                            || round.workflow.replayed_failures_need_check(attempt)
                    })
                })))
}

pub(super) fn sync_round(
    repo: &Repository,
    lock: &RoundLock,
    mut round: Round,
    recording: &Recording,
    current: &E2eEventSessionStatus,
) -> Result<Round> {
    if update_round(repo, &mut round, recording, current)? {
        repo.reserve_worktrees(lock, &mut round)?;
        return repo.save_round(lock, round);
    }
    Ok(round)
}

fn update_round(
    repo: &Repository,
    round: &mut Round,
    recording: &Recording,
    current: &E2eEventSessionStatus,
) -> Result<bool> {
    // Preflight can fail before the engine creates an attempt. Count only an
    // observed attempt so getting through preflight can be retried.
    let engine_attempt_recorded = current
        .attempt
        .as_ref()
        .is_some_and(|attempt| round.note_engine_attempt(attempt));
    let inventory_changed =
        current.state != E2eEventSessionState::Running && round.needs_api_inventory(&repo.head);
    if inventory_changed {
        let inventory = session::recorded_apis(&repo.root, &recording.root)?;
        round.refresh_api_inventory(&inventory, &repo.head);
    }
    if round.ungrouped_apis() > 0 {
        return Ok(inventory_changed || engine_attempt_recorded);
    }
    let findings_checked = if matches!(
        current.state,
        E2eEventSessionState::Failed | E2eEventSessionState::Passed
    ) && let Some(attempt) = &current.attempt
    {
        round
            .workflow
            .check_policy_findings(&repo.root, &repo.head, attempt)?
    } else {
        false
    };
    let retired =
        current.state == E2eEventSessionState::Passed && round.workflow.has_lookahead_work();
    if retired {
        round.workflow.retire_lookahead_work();
    }
    let mut replayed_failures_checked = false;
    if let Some(seq) = failed_sequence(current) {
        let attempt = current
            .attempt
            .as_ref()
            .context("a failure has no Replay attempt")?;
        if !round.workflow.failure_observed(attempt, seq) {
            round.workflow.observe_failure(
                &repo.root,
                &recording.root,
                &repo.head,
                attempt,
                seq,
            )?;
            round.workflow.check_replayed_failures(attempt, seq)?;
            return Ok(true);
        }
        replayed_failures_checked = round.workflow.check_replayed_failures(attempt, seq)?;
    }
    Ok(inventory_changed
        || retired
        || findings_checked
        || replayed_failures_checked
        || engine_attempt_recorded)
}

fn failed_sequence(current: &E2eEventSessionStatus) -> Option<u64> {
    if current.state == E2eEventSessionState::Failed {
        current.attempt.as_ref().and_then(mismatch_sequence)
    } else {
        None
    }
}

fn acknowledgement(recording: &Recording, pretty: bool) -> Result<()> {
    print_json(
        &json!({"accepted":true,"recording_id":recording.id,"next":{"command":["status"]}}),
        pretty,
    )
}

pub(super) fn evidence_recording(root: &Path, id: Option<&str>) -> Result<Recording> {
    if let Some(id) = id {
        return Recording::load(root, id);
    }
    let repo = Repository::load(root)?;
    let round = require_round(&repo)?;
    round_recording(&repo, &round, None)
}

pub(super) fn require_round(repo: &Repository) -> Result<Round> {
    repo.read_round()?
        .context("start or resume a regression work branch; inspect be-replay status")
}

fn require_committed_configuration(root: &Path) -> Result<()> {
    let changes = execution_identity::configuration_changes(root)?;
    ensure!(
        changes.is_empty(),
        "commit the managed configuration before continuing: {}",
        changes
            .iter()
            .map(|change| change.path.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(())
}

pub(super) fn round_recording(
    repo: &Repository,
    round: &Round,
    id: Option<&str>,
) -> Result<Recording> {
    ensure!(
        id.is_none_or(|id| id == round.recording_id),
        "round uses recording {}; select the requested recording with switch-recording-id",
        round.recording_id,
    );
    let recording = Recording::load(&repo.root, &round.recording_id)?;
    round.validate_recording(&recording)?;
    Ok(recording)
}

pub(super) fn current_attempt(
    repo: &Repository,
    round: &Round,
    recording: &Recording,
) -> Result<E2eEventSessionStatus> {
    status_e2e_event_session(&repo.root, &recording.root, Some(&round.run_key), None)
}

fn current_action(
    repo: &Repository,
    round: &Round,
    current: &E2eEventSessionStatus,
) -> Result<super::status::AttemptAction> {
    attempt_action(repo, round, current.state, current.attempt.as_ref())
}

fn publish_result(
    repo: &Repository,
    round: &Round,
    recording: &Recording,
    result: E2eEventSessionResult,
    apis: BTreeMap<String, session::SessionApiCounts>,
    pretty: bool,
) -> Result<()> {
    let progress = if result.passed {
        session::publish_passed_progress(&repo.root, &recording.root, &apis)
    } else {
        Ok(false)
    };
    let state = if result.passed {
        E2eEventSessionState::Passed
    } else {
        E2eEventSessionState::Failed
    };
    let action = attempt_action(repo, round, state, Some(&result))?;
    let mut report = json!({
        "recording_id":recording.id, "branch":round.branch, "session":result, "apis":apis,
        "progress_published":progress.as_ref().copied().unwrap_or(false), "action":action.output
    });
    round
        .workflow
        .attach_handoff(&mut report, AssignmentDetail::Summary);
    if let Err(error) = &progress {
        report["progress_publication_error"] = json!(format!("{error:#}"));
    }
    print_json(&report, pretty)?;
    ensure!(result.passed, "Source session Replay failed");
    progress?;
    Ok(())
}
