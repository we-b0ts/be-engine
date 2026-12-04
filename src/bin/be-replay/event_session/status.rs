//! Compact Replay state and the coordinator's current action.

use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{Value, json};
use traffic_e2e::{
    E2eEventSessionApiProgress, E2eEventSessionPhase, E2eEventSessionResult, E2eEventSessionState,
    E2eEventSessionStatus, build_info, execution_identity, session, status_e2e_event_session,
};
use uuid::Uuid;

use crate::{
    handoff::Task,
    round::{self, EngineRetryBlocker, Recording, Repository, Round, RoundLocation},
};

use super::policy_review::{PendingReview, REVIEWED_POLICY_PATH};
#[cfg(test)]
use crate::handoff::AssignmentDetail;

mod coordinator_view;
mod diagnostic_retry;
mod recording_retry;
pub(super) use coordinator_view::{
    coordinator_snapshot, publish_action, show, task_detail, watch_timeout,
};
pub(super) use diagnostic_retry::ADVANCE_REASON as DIAGNOSTIC_RETRY_REASON;
pub(super) struct AttemptAction {
    pub state: Value,
    pub output: Value,
    pub task: Option<Task>,
}

pub(super) fn attempt_action(
    repo: &Repository,
    round: &Round,
    state: E2eEventSessionState,
    attempt: Option<&E2eEventSessionResult>,
    setup_failure: Option<&E2eEventSessionResult>,
) -> Result<AttemptAction> {
    use E2eEventSessionState::{Failed, Interrupted, NotStarted, Passed, Running};

    let mut state_label = json!(state);
    let mismatch = attempt.and_then(mismatch_sequence);
    if let (Failed, Some(failed), Some(seq)) = (state, attempt, mismatch)
        && let Some(action) = diagnostic_retry::action(repo, round, failed, seq)?
    {
        return Ok(AttemptAction {
            state: state_label,
            output: action,
            task: None,
        });
    }
    if let (Failed, Some(failed), Some(seq)) = (state, attempt, mismatch)
        && let Some(fingerprint) = round.workflow.timer_plan_fix_fingerprint(failed, seq)
        && round.workflow.frontier_retry_covers_batch(failed, mismatch)
        && !round.workflow.policy_repairs_pending()
    {
        let output = if failed.target_commit.as_deref() != Some(repo.head.as_str())
            || execution_identity::session_timer_plan_fingerprint(&repo.root, &round.recording_id)?
                .as_deref()
                != Some(fingerprint)
        {
            round.workflow.implementation_action()
        } else if let Some(blocker) = round.workflow.policy_engine_revision_blocker() {
            blocker
        } else {
            json!({
                "kind":"advance_required", "command":["run"],
                "summary":"Verify the implementer's recording timer plan repair in Replay.",
                "details":{"reason":"timer_plan_changed","seq":seq,"target_commit":repo.head}
            })
        };
        return Ok(AttemptAction {
            state: state_label,
            output: round.workflow.prioritize_worker_action(output, state),
            task: None,
        });
    }
    if matches!(state, Failed | Passed)
        && let Some(attempt) = attempt
        && let Some(review) = &round.workflow.timer_review
        && round
            .workflow
            .frontier_retry_covers_batch(attempt, mismatch)
        && review.accepted_corrections(&repo.root, &round.recording_id, attempt)?
    {
        let output = if let Some(candidate) = round.workflow.candidate_commit(attempt)
            && !execution_identity::configuration_only_between(&repo.root, candidate, &repo.head)?
        {
            candidate_action(candidate, &repo.head)
        } else if round.workflow.policy_repairs_pending() {
            round.workflow.implementation_action()
        } else if let Some(blocker) = round.workflow.policy_engine_revision_blocker() {
            blocker
        } else {
            json!({
                "kind":"advance_required", "command":["run"],
                "summary":"Verify the approved recording-local timer corrections in Replay.",
                "details":{"reason":"reviewed_timer_corrections","target_commit":repo.head}
            })
        };
        return Ok(AttemptAction {
            state: state_label,
            output,
            task: None,
        });
    }
    let needs_frontier_evidence = attempt.is_some_and(|failed| {
        failed.target_commit.as_deref() == Some(repo.head.as_str())
            && legacy_response_without_evidence(failed)
    });
    let window_retry = if let (Failed, Some(failed), Some(_)) = (state, attempt, mismatch)
        && let Some(pending_gaps) = round.workflow.engine_retry_pending_gaps(
            failed,
            build_info::ENGINE_FINGERPRINT,
            needs_frontier_evidence,
        ) {
        Some((
            pending_gaps,
            round.engine_retry_blocker(repo, failed, pending_gaps, setup_failure)?,
        ))
    } else {
        None
    };
    let recording_retry = if let (Failed, Some(failed), Some(seq)) = (state, attempt, mismatch)
        && !matches!(window_retry, Some((_, None)))
    {
        recording_retry::action(repo, round, failed, seq)?
    } else {
        None
    };
    // A fresh attempt yields current policy evidence. An older review should
    // also leave room to report any gate on that retry of a recorded gap.
    let review_after_retry = attempt
        .and_then(|attempt| attempt.engine_revision.as_deref())
        .is_some_and(|revision| revision != build_info::ENGINE_FINGERPRINT)
        && matches!(
            window_retry,
            Some((_, None))
                | Some((
                    1..,
                    Some(
                        EngineRetryBlocker::MissingAttemptIdentity
                            | EngineRetryBlocker::EngineAlreadyTried,
                    ),
                ))
        );
    if let Some(attempt) = attempt
        && !review_after_retry
        && recording_retry.is_none()
    {
        let seq = mismatch;
        if state == Passed || matches!(state, Running | Failed) && seq.is_some() {
            let review = PendingReview::load(&repo.root, attempt, state == Running, |key| {
                round.workflow.policy_decided(key)
            })?;
            let timers = super::timer_review::Pending::load(
                &repo.root,
                round,
                attempt,
                timer_review_sequence(attempt),
                state == Running,
            )?;
            let response_repairs = attempt.events.deferred_findings.as_ref();
            let http_header_repairs = attempt.events.deferred_http_header_findings.as_ref();
            let ownership_required = round.ungrouped_apis() == 0
                && seq.is_some_and(|seq| round.workflow.failure_owner(seq).is_none());
            if review.is_some()
                || timers.is_some()
                || ownership_required
                    && (response_repairs.is_some() || http_header_repairs.is_some())
            {
                let mut details = json!({
                    "pending_count": 0,
                    "ownership_required": ownership_required,
                    "submission_ready": state != Running,
                });
                if let Some(review) = review {
                    details["evidence"] = json!(review.evidence());
                    details["inference_file"] = json!(review.inference_file());
                    details["reviewed_policy"] = json!(repo.root.join(REVIEWED_POLICY_PATH));
                    details["pending_count"] = json!(review.count());
                    details["pending_indices"] = json!(review.indices());
                    details["truncated"] = json!(review.truncated());
                }
                if let Some(timers) = timers {
                    details["timer_review"] = timers.details;
                }
                if let Some(repair) = response_repairs {
                    details["response_repairs"] = json!(repair);
                }
                if let Some(repair) = http_header_repairs {
                    details["http_header_repairs"] = json!(repair);
                }
                let task = Task::policy_review(&round.run_key, &attempt.attempt_id, seq, details);
                return Ok(delegated_action(round, task, state_label));
            }
        }
    }
    if state != Running && round.ungrouped_apis() > 0 {
        let task = Task::grouping(
            &round.recording_id,
            &round.run_key,
            &repo.head,
            round.ungrouped_apis(),
        );
        return Ok(delegated_action(round, task, state_label));
    }
    if let Some(previous) = attempt
        && previous.engine_revision.as_deref() == Some(build_info::ENGINE_FINGERPRINT)
        && (state == Passed
            || state == Failed
                && mismatch.is_some_and(|seq| round.workflow.reported_frontier_gap(previous, seq)))
        && !round.workflow.has_candidate(previous)
        && !round.workflow.policy_repairs_pending()
        && round
            .workflow
            .frontier_retry_covers_batch(previous, mismatch)
        && round.workflow.can_retry_request_policy(
            &repo.root,
            &previous.recording_root,
            &previous.identity(),
            &repo.head,
            mismatch,
        )?
    {
        let action = json!({
            "kind":"advance_required", "command":["run"],
            "summary":"Verify the committed request matching policy in Replay.",
            "details":{"reason":"reviewed_request_policy_changed","target_commit":repo.head}
        });
        return Ok(AttemptAction {
            state: state_label,
            output: round.workflow.prioritize_worker_action(action, state),
            task: None,
        });
    }
    let action = match (state, attempt) {
        (NotStarted, _) => round
            .workflow
            .first_run_action()
            .unwrap_or_else(|| run_action("Run the selected Source recording.")),
        (Running, Some(active)) => wait_for_replay(active.phase),
        (Interrupted, Some(_)) => run_action("Restart the interrupted Replay."),
        (Failed, Some(last)) => {
            if let Some(commit) = round.workflow.candidate_commit(last) {
                registered_candidate_action(repo, commit)?
            } else if is_engine_failure(last) {
                match round.engine_retry_blocker(repo, last, 0, setup_failure)? {
                    Some(blocker) => blocked_engine_replay(
                        repo,
                        json!({"details":{"reason":"replay_engine_failure"}}),
                        Some(blocker),
                    ),
                    None => engine_retry_action(&repo.head, None),
                }
            } else if let Some(seq) = mismatch {
                if let Some((pending_engine_gaps, None)) = window_retry {
                    let mut action = engine_retry_action(&repo.head, Some(pending_engine_gaps));
                    if needs_frontier_evidence {
                        action["summary"] = json!(
                            "Replay this Target with the updated engine to obtain the response difference evidence."
                        );
                    }
                    action
                } else if let Some(action) = recording_retry {
                    action
                } else if let Some(owner) = round.workflow.failure_owner(seq) {
                    if let Some(ready) = round.workflow.ready_integration(Some(last)) {
                        let task =
                            Task::integration(&round.run_key, &last.attempt_id, ready, Some(seq));
                        return Ok(delegated_action(round, task, state_label));
                    }
                    // The analyst can resolve unowned events while the
                    // coordinator starts workers for the known owners.
                    if let Some(task) = round
                        .workflow
                        .lookahead_task(&round.run_key, &last.attempt_id)
                    {
                        return Ok(delegated_action(round, task, state_label));
                    }
                    let mut repair = round.workflow.repair_action(owner);
                    if repair["details"]["reason"] == "unresolved_window_ownership"
                        && let Some(task) = round
                            .workflow
                            .lookahead_delivery_task(&round.run_key, &last.attempt_id)
                    {
                        repair["role"] = json!("issue-analyst");
                        repair["task_type"] = json!("lookahead-ownership");
                        repair["query"] = json!(["task", task.id()]);
                    }
                    let frontier_gap = repair["details"]["reason"] == "reported_engine_gap"
                        && repair["details"]["seq"].as_u64() == Some(seq);
                    if frontier_gap && let Some(revision) = last.engine_revision.as_deref() {
                        repair["details"]["reported_engine_revision"] = json!(revision);
                    }
                    if repair["kind"] == "engine_update_required"
                        && repair["details"]["reported_engine_revision"]
                            .as_str()
                            .or(last.engine_revision.as_deref())
                            .is_some_and(|revision| revision != build_info::ENGINE_FINGERPRINT)
                    {
                        blocked_engine_replay(
                            repo,
                            repair,
                            window_retry.and_then(|(_, blocker)| blocker),
                        )
                    } else {
                        repair
                    }
                } else {
                    let task = round
                        .workflow
                        .ownership_task(&round.run_key, &last.attempt_id, seq);
                    return Ok(delegated_action(round, task, state_label));
                }
            } else {
                super::admission::execution_setup(repo, last)
            }
        }
        (Passed, Some(last)) => {
            if let Some(commit) = round.workflow.candidate_commit(last) {
                registered_candidate_action(repo, commit)?
            } else if let Some(ready) = round.workflow.ready_integration(None) {
                let task = Task::integration(&round.run_key, &last.attempt_id, ready, None);
                return Ok(delegated_action(round, task, state_label));
            } else if round.workflow.policy_repairs_pending()
                || round.workflow.policy_checks_pending()
            {
                round.workflow.implementation_action()
            } else if let Some(blocker) = round.workflow.policy_engine_revision_blocker() {
                blocker
            } else if !same_reviewed_candidate(repo, last)?
                || timer_plan_changed(repo, round, last)?
                || !last.target_inputs.as_deref().is_some_and(|inputs| {
                    execution_identity::repository_fingerprint(&repo.root)
                        .is_ok_and(|current| current == inputs)
                })
            {
                state_label = json!("candidate_changed");
                run_action("Verify the current Target revision and inputs.")
            } else if round.workflow.policy_engine_retry_needed(last) {
                engine_retry_action(&repo.head, None)
            } else if round.workflow.has_policy_findings() {
                json!({
                    "kind":"setup_required",
                    "summary":"Recover complete Replay inference evidence for the reviewed findings.",
                    "details":{"reason":"policy_verification_incomplete"}
                })
            } else if round.workflow.pending_api_work() {
                round.workflow.implementation_action()
            } else {
                json!({"kind":"complete", "summary":"Replay passed for this Target and the required API work is complete. Check final delivery readiness for this revision."})
            }
        }
        _ => unreachable!("only not_started has no attempt"),
    };
    let kind = action["kind"].as_str();
    let action = if (matches!(
        kind,
        Some(
            "advance_required" | "setup_required" | "engine_update_required" | "restore_candidate"
        )
    ) && round.workflow.policy_checks_pending())
        || ((kind == Some("advance_required") || super::admission::is_execution_setup(&action))
            && round.workflow.policy_repairs_pending())
    {
        round.workflow.implementation_action()
    } else if action["kind"] == "advance_required"
        && let Some(blocker) = round.workflow.policy_engine_revision_blocker()
    {
        blocker
    } else {
        action
    };
    Ok(AttemptAction {
        state: state_label,
        output: round.workflow.prioritize_worker_action(action, state),
        task: None,
    })
}

fn wait_for_replay(phase: E2eEventSessionPhase) -> Value {
    use E2eEventSessionPhase::*;

    let summary = match phase {
        PreparingReplay => "Wait for Replay preparation.",
        Building => "Wait for the Target image build.",
        StartingTarget => "Wait for Target startup.",
        Replaying => "Wait for event matching to finish.",
        Finalizing | Complete => "Wait for Replay results to be published.",
    };
    json!({"kind":"wait_required", "summary":summary, "query":["status"]})
}

fn blocked_engine_replay(
    repo: &Repository,
    mut action: Value,
    blocker: Option<EngineRetryBlocker>,
) -> Value {
    use EngineRetryBlocker::*;

    let (kind, summary) = match blocker {
        Some(CurrentEngine | EngineAlreadyTried) => (
            "engine_update_required",
            "Follow up on the engine failure and install the revision that addresses it.",
        ),
        Some(TargetRevisionChanged) => (
            "setup_required",
            "Resolve the Target revision change before retrying this engine failure.",
        ),
        Some(MissingAttemptIdentity) => (
            "setup_required",
            "Resolve the missing engine or Target revision in the failed attempt.",
        ),
        Some(RegisteredCandidate) => (
            "setup_required",
            "Verify the registered Target candidate before retrying this engine failure.",
        ),
        None => (
            "setup_required",
            "Finish the pending window work before replaying the reported engine gap.",
        ),
    };
    action["kind"] = json!(kind);
    action["summary"] = json!(summary);
    action["details"]["retry_blocked_by"] =
        blocker.map_or_else(|| json!("pending_window_work"), |blocker| json!(blocker));
    if matches!(blocker, Some(TargetRevisionChanged)) {
        action["details"]["head"] = json!(repo.head);
    }
    action
}

fn engine_retry_action(target_commit: &str, pending_engine_gaps: Option<usize>) -> Value {
    let mut action = json!({
        "kind":"advance_required",
        "summary":"Replay the current Target HEAD once with the updated engine.",
        "details":{"reason":"engine_changed", "target_commit":target_commit},
        "command":["run"]
    });
    if let Some(count) = pending_engine_gaps {
        action["details"]["pending_engine_gaps"] = json!(count);
    }
    action
}

fn same_reviewed_candidate(repo: &Repository, attempt: &E2eEventSessionResult) -> Result<bool> {
    let Some(commit) = attempt.target_commit.as_deref() else {
        return Ok(false);
    };
    execution_identity::reviewed_policy_only_between(&repo.root, commit, &repo.head)
}

fn timer_plan_changed(
    repo: &Repository,
    round: &Round,
    attempt: &E2eEventSessionResult,
) -> Result<bool> {
    Ok(
        execution_identity::session_timer_plan_fingerprint(&repo.root, &round.recording_id)?
            != attempt.timer_plan_fingerprint,
    )
}

fn delegated_action(round: &Round, task: Task, state: Value) -> AttemptAction {
    AttemptAction {
        state,
        output: round.workflow.task_action(&task),
        task: Some(task),
    }
}

pub(super) fn candidate_action(commit: &str, head: &str) -> Value {
    if commit == head {
        json!({
            "kind":"advance_required", "summary":"Verify the registered Target candidate.",
            "details":{"candidate_commit":commit}, "command":["run"]
        })
    } else {
        json!({
            "kind":"restore_candidate", "summary":"Restore the registered Target candidate, then check status.",
            "details":{"candidate_commit":commit, "head":head}, "query":["status"]
        })
    }
}

fn registered_candidate_action(repo: &Repository, candidate: &str) -> Result<Value> {
    if candidate != repo.head
        && crate::handoff::is_ancestor(&repo.root, candidate, &repo.head)?
        && execution_identity::reviewed_policy_only_between(&repo.root, candidate, &repo.head)?
    {
        return Ok(json!({
            "kind":"advance_required", "command":["run"],
            "summary":"Verify the registered Target candidate with its committed reviewed policy.",
            "details":{"candidate_commit":candidate,"target_commit":repo.head}
        }));
    }
    Ok(candidate_action(candidate, &repo.head))
}

fn entry_status(repo: &Repository, id: Option<&str>, needs_switch: bool) -> Result<Value> {
    if let Some(id) = id {
        Recording::load(&repo.root, id)?;
    }
    let action = if let Some(action) = configuration_action(&repo.root)? {
        action
    } else {
        match id {
            _ if repo.branch.is_none() => json!({
                "kind":"checkout_target_branch", "summary":"Check out a named Target branch."
            }),
            None => json!({
                "kind":"select_recording", "summary":"Select a sealed Source recording.",
                "details":{"recording_ids":round::recordings(&repo.root)?},
                "query":["status", "--recording-run-id", "<ID>"]
            }),
            Some(id) if repo.on_base() => json!({
                "kind":"confirm_regression", "summary":"Ask the user to approve a regression round.",
                "command_after_approval":["run", "--user-confirm", "--recording-run-id", id]
            }),
            Some(id) if needs_switch => switch_action(id),
            Some(id) => json!({
                "kind":"advance_required", "summary":"Run the selected Source recording.",
                "command":["run", "--recording-run-id", id]
            }),
        }
    };
    Ok(json!({
        "recording_id":id, "branch":repo.branch, "engine_revision":build_info::ENGINE_FINGERPRINT,
        "state":"not_started",
        "phase":null, "progress":null, "session":null, "action":action
    }))
}

pub(super) fn configuration_action(root: &Path) -> Result<Option<Value>> {
    let changes = execution_identity::configuration_changes(root)?;
    Ok((!changes.is_empty()).then(|| json!({
        "kind":"configuration_commit_required",
        "summary":"Review and commit the managed configuration, then check status.",
        "details":{"files":changes.iter().map(|change| change.path.as_str()).collect::<Vec<_>>()},
        "query":["status"]
    })))
}

fn run_action(summary: &str) -> Value {
    json!({"kind":"advance_required", "summary":summary, "command":["run"]})
}

fn switch_action(id: &str) -> Value {
    json!({
        "kind":"switch_recording", "summary":"Switch the active Source recording.",
        "command":["switch-recording-id", id]
    })
}

fn historical_status(
    repo: &Repository,
    location: Option<&RoundLocation>,
    id: Option<&str>,
    run_key: Option<&str>,
    attempt_id: Option<Uuid>,
) -> Result<Value> {
    let id = id
        .or(location.map(|location| location.recording_id.as_str()))
        .context("specify --recording-run-id for historical status")?;
    let key = run_key.or(location
        .filter(|location| location.recording_id == id)
        .map(|location| location.run_key.as_str()));
    let recording = Recording::load(&repo.root, id)?;
    let status = status_e2e_event_session(&repo.root, &recording.root, key, attempt_id)?;
    let attempt = status.attempt.as_ref();
    let mut output = attempt_fields(&status, &recording.root);
    output["recording_id"] = json!(id);
    output["run_key"] = json!(attempt.map(|attempt| attempt.run_key.as_str()).or(key));
    output["state"] = json!(status.state);
    output["action"] = Value::Null;
    Ok(output)
}

fn attempt_fields(status: &E2eEventSessionStatus, root: &Path) -> Value {
    let attempt = status.attempt.as_ref();
    let progress = attempt.map(|attempt| status_progress(attempt, status, root));
    let mut fields = json!({
        "engine_revision": build_info::ENGINE_FINGERPRINT,
        "phase": attempt.map(|attempt| attempt.phase),
        "progress": progress,
        "session": attempt.map(E2eEventSessionResult::identity),
    });
    if let Some(failure) = attempt.and_then(failure_view) {
        let mut view = json!(failure);
        if status.state == E2eEventSessionState::Failed
            && failure.expected.is_some()
            && let Some(seq) = failure.seq
            && let Some(previous) = &status.previous_attempt
            && progress
                .as_ref()
                .and_then(|progress| progress.previous_last_seq)
                .is_some_and(|last| seq <= last)
        {
            view["previous_attempt"] = json!(previous);
        }
        fields["failure"] = view;
    }
    if let Some(repairs) = attempt.and_then(|attempt| attempt.events.deferred_findings.as_ref()) {
        fields["response_repairs"] = json!(repairs);
    }
    if let Some(repairs) =
        attempt.and_then(|attempt| attempt.events.deferred_http_header_findings.as_ref())
    {
        fields["http_header_repairs"] = json!(repairs);
    }
    fields
}

#[derive(Serialize)]
struct StatusProgress {
    last_seq: Option<u64>,
    end_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_last_seq: Option<u64>,
    apis: E2eEventSessionApiProgress,
    cases: CaseProgress,
}

#[derive(Serialize)]
struct CaseProgress {
    completed: Option<u64>,
    total: Option<u64>,
}

fn status_progress(
    attempt: &E2eEventSessionResult,
    status: &E2eEventSessionStatus,
    recording: &Path,
) -> StatusProgress {
    // A historical or damaged recording may have no readable end sequence.
    let end_seq = session::recording_end_sequence(recording).ok().flatten();
    StatusProgress {
        last_seq: reached_sequence(
            attempt.events.last_sequence,
            attempt.events.complete,
            end_seq,
        ),
        end_seq,
        previous_last_seq: status.previous_events.and_then(|previous| {
            reached_sequence(previous.last_sequence, previous.complete, end_seq)
        }),
        apis: attempt.apis,
        cases: CaseProgress {
            completed: attempt.cases.total.map(|_| attempt.cases.completed),
            total: attempt
                .cases
                .total
                .or_else(|| session::recording_case_total(recording).ok()),
        },
    }
}

fn reached_sequence(last_seq: Option<u64>, complete: bool, end_seq: Option<u64>) -> Option<u64> {
    end_seq.filter(|_| complete).or(last_seq)
}

#[derive(Serialize)]
struct Failure<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected: Option<Expected<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_observation_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observation_role: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    later_source_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    optimistic_timer_wakes: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<&'static str>,
}

#[derive(Serialize)]
struct Expected<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dependency_sequence: Option<u64>,
}

pub(super) fn timer_review_sequence(attempt: &E2eEventSessionResult) -> Option<u64> {
    if is_engine_failure(attempt) {
        return None;
    }
    mismatch(attempt)
        .map(|(_, seq)| seq)
        .or_else(|| attempt.events.first_deferred_sequence())
        .or_else(|| {
            (attempt.passed && attempt.events.complete)
                .then_some(attempt.events.last_sequence)
                .flatten()
        })
}

pub(super) fn mismatch_sequence(attempt: &E2eEventSessionResult) -> Option<u64> {
    if is_engine_failure(attempt) {
        return None;
    }
    attempt
        .events
        .first_deferred_sequence()
        .or_else(|| mismatch(attempt).map(|(_, seq)| seq))
}

pub(super) fn execution_failure(status: &E2eEventSessionStatus) -> Option<&E2eEventSessionResult> {
    let attempt = status.attempt.as_ref()?;
    (status.state == E2eEventSessionState::Failed
        && !is_engine_failure(attempt)
        && mismatch_sequence(attempt).is_none())
    .then_some(attempt)
}

fn is_engine_failure(attempt: &E2eEventSessionResult) -> bool {
    attempt.events.failure.as_ref().is_some_and(|failure| {
        failure["origin"] == "engine"
            || failure["reason"].as_str().is_some_and(|reason| {
                // Older Session writers could expire an output while the
                // driver was still waiting for other events at the frontier.
                matches!(
                    reason,
                    "recorded output sequence wait timed out"
                        | "policy inference exceeds its bounded Source inventory"
                        | "inferred value-field inventory exceeds its bound"
                        | "response identity constraint bound exceeded"
                )
                    // Older Session requests could also expire before their
                    // turn while Replay still owed an earlier event.
                    || (reason == "next recorded dependency request timed out"
                        && failure["expected"]["kind"]
                            .as_str()
                            .is_some_and(|kind| kind != "request"))
                    // Older engines could also exhaust the comparison budget
                    // while materializing a recorded MySQL response.
                    || (reason.starts_with("derived response violates its time contracts:")
                        && reason.contains("contract comparison limit exceeded"))
            })
    })
}

fn legacy_response_without_evidence(attempt: &E2eEventSessionResult) -> bool {
    attempt.events.failure.as_ref().is_some_and(|failure| {
        failure["expected"]["kind"] == "primary_response_end"
            && failure["reason"]
                .as_str()
                .and_then(|reason| reason.strip_prefix("Target primary HTTP response differs ("))
                .and_then(|count| count.strip_suffix(" differences)"))
                .is_some_and(|count| count.parse::<usize>().is_ok())
    })
}

fn expected_failure_event<'a>(
    attempt: &'a E2eEventSessionResult,
    failure: &'a Value,
) -> Option<(&'a Value, u64)> {
    let expected = failure
        .get("expected")
        .or(attempt.events.expected.as_ref())?;
    let seq = expected["sequence"].as_u64().filter(|seq| *seq > 0)?;
    Some((expected, seq))
}

fn mismatch(attempt: &E2eEventSessionResult) -> Option<(&Value, u64)> {
    if attempt.events.complete
        || !matches!(
            attempt.phase,
            E2eEventSessionPhase::StartingTarget | E2eEventSessionPhase::Replaying
        )
    {
        return None;
    }
    let failure = attempt.events.failure.as_ref()?;
    let (expected, seq) = expected_failure_event(attempt, failure)?;
    let reason = failure["reason"].as_str().unwrap_or_default();
    // The streaming reader can report an artifact failure while a cursor exists.
    let source_read_failed = reason.starts_with("prepare Source Session event:");
    let starting_target_failed = attempt.phase == E2eEventSessionPhase::StartingTarget
        && failure["reported_sequence"]
            .as_u64()
            .is_some_and(|reported| {
                Some(reported) == attempt.events.last_sequence && reported < seq
            });
    (!source_read_failed && !starting_target_failed).then_some((expected, seq))
}

fn failure_view(attempt: &E2eEventSessionResult) -> Option<Failure<'_>> {
    let failure = attempt.events.failure.as_ref();
    if failure.is_none() && attempt.error.is_none() {
        return None;
    }
    let engine_failure = is_engine_failure(attempt);
    let expected = if engine_failure {
        failure.and_then(|failure| expected_failure_event(attempt, failure))
    } else {
        mismatch(attempt)
    };
    let seq = expected
        .map(|(_, seq)| seq)
        .or_else(|| failure?["reported_sequence"].as_u64());
    let expected = expected.and_then(|(event, _)| {
        let kind = event["kind"].as_str();
        let dependency_sequence = event["dependency_sequence"].as_u64().filter(|seq| *seq > 0);
        (kind.is_some() || dependency_sequence.is_some()).then_some(Expected {
            kind,
            dependency_sequence,
        })
    });
    Some(Failure {
        seq,
        expected,
        optimistic_timer_wakes: failure.and_then(|failure| failure.get("optimistic_timer_wakes")),
        reason: failure
            .and_then(|failure| failure["reason"].as_str())
            .or(attempt.error.as_deref()),
        target_observation_id: failure
            .and_then(|failure| failure["target_observation_id"].as_str()),
        observation_role: failure.and_then(|failure| failure["observation_role"].as_str()),
        later_source_seq: failure.and_then(|failure| failure["later_source_seq"].as_u64()),
        origin: engine_failure.then_some("engine"),
    })
}

#[cfg(test)]
mod tests {
    use traffic_e2e::E2eEventSessionProgress;

    use super::*;

    pub(super) fn attempt(
        phase: E2eEventSessionPhase,
        failure: Option<Value>,
    ) -> E2eEventSessionResult {
        E2eEventSessionResult {
            run_key: "fixture".into(),
            attempt_id: Uuid::from_u128(1).simple().to_string(),
            recording_root: "/recording".into(),
            target_commit: None,
            target_inputs: None,
            timer_plan_fingerprint: None,
            engine_revision: None,
            target_image_id: None,
            passed: false,
            events: E2eEventSessionProgress {
                last_sequence: Some(8),
                expected: Some(json!({"sequence": 10, "kind":"request"})),
                failure,
                ..Default::default()
            },
            phase,
            apis: Default::default(),
            cases: Default::default(),
            error: None,
            progress: "/progress.json".into(),
            report: "/report.json".into(),
        }
    }

    #[test]
    fn a_timeout_exposes_the_observation_role_recorded_by_its_engine() {
        let mut failed = attempt(
            E2eEventSessionPhase::Replaying,
            Some(
                json!({"reason":"next recorded dependency request timed out",
                "expected":{"sequence":9,"kind":"request","dependency_sequence":9},
                "target_observation_id":"waiting-target", "observation_role":"pending_request"}),
            ),
        );
        let failure = json!(failure_view(&failed));
        assert_eq!(failure["observation_role"], "pending_request");
        assert_eq!(failure["target_observation_id"], "waiting-target");
        assert_eq!(failure["seq"], 9);
        failed
            .events
            .failure
            .as_mut()
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("observation_role");
        assert!(
            json!(failure_view(&failed))
                .get("observation_role")
                .is_none()
        );
    }

    #[test]
    fn failure_shows_the_expected_event_frozen_at_the_first_mismatch() {
        let attempt = attempt(
            E2eEventSessionPhase::Replaying,
            Some(json!({
                "reason":"request mismatch",
                "expected":{"sequence":9,"kind":"request","dependency_sequence":9,"offset_micros":9100},
                "reported_sequence":15,
                "later_source_seq":16
            })),
        );
        assert_eq!(
            json!(failure_view(&attempt)),
            json!({"seq":9,"expected":{"kind":"request","dependency_sequence":9},
                "reason":"request mismatch","later_source_seq":16})
        );
        assert_eq!(mismatch_sequence(&attempt), Some(9));
    }

    #[test]
    fn failure_points_to_the_previous_attempt_that_reached_the_sequence() {
        let attempt = attempt(
            E2eEventSessionPhase::Replaying,
            Some(json!({"reason":"request mismatch"})),
        );
        let baseline = json!({
            "attempt_id":Uuid::from_u128(2).simple().to_string(),
            "target_commit":"previous-target",
            "engine_revision":"previous-engine"
        });
        let mut status = E2eEventSessionStatus {
            state: E2eEventSessionState::Failed,
            progress: None,
            attempt: Some(attempt),
            previous_events: serde_json::from_value(json!({
                "last_sequence":11, "complete":false
            }))
            .unwrap(),
            previous_attempt: serde_json::from_value(baseline.clone()).unwrap(),
            previous_replay_attempt: None,
        };
        let recording = Path::new("/recording");
        let fields = attempt_fields(&status, recording);
        assert_eq!(fields["failure"]["previous_attempt"], baseline);
        assert_eq!(fields["progress"]["previous_last_seq"], 11);

        status.previous_events.as_mut().unwrap().last_sequence = Some(9);
        assert!(
            attempt_fields(&status, recording)["failure"]
                .get("previous_attempt")
                .is_none()
        );
    }

    #[test]
    fn setup_and_source_read_failures_do_not_claim_a_target_mismatch() {
        let mut build = attempt(E2eEventSessionPhase::Building, None);
        build.error = Some("build failed".into());
        assert_eq!(
            json!(failure_view(&build)),
            json!({"reason":"build failed"})
        );
        let source = attempt(
            E2eEventSessionPhase::Replaying,
            Some(json!({
                "reported_sequence":13,"reason":"prepare Source Session event: invalid Source row"
            })),
        );
        assert_eq!(mismatch_sequence(&source), None);
        assert_eq!(
            json!(failure_view(&source)),
            json!({"seq":13,"reason":"prepare Source Session event: invalid Source row"})
        );
    }

    #[test]
    fn old_blob_preparation_failure_keeps_its_position_without_claiming_a_mismatch() {
        let reason = r#"derived response violates its time contracts: [Difference { pointer: "/16383", reason: "contract comparison limit exceeded" }]"#;
        let attempt = attempt(
            E2eEventSessionPhase::StartingTarget,
            Some(json!({
                "expected":{"sequence":169,"kind":"response_headers","dependency_sequence":166},
                "reported_sequence":166,
                "reason":reason,
            })),
        );
        assert_eq!(mismatch_sequence(&attempt), None);
        assert_eq!(
            json!(failure_view(&attempt)),
            json!({
                "seq":169,
                "expected":{"kind":"response_headers","dependency_sequence":166},
                "reason":reason,"origin":"engine",
            })
        );
    }
}

#[cfg(test)]
mod policy_review_tests;
