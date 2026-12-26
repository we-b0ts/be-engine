//! Coordinator status, bounded watches, and task-bound role inputs.
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    fs,
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::Path,
    process::Command,
    time::Duration,
};
use traffic_e2e::{
    E2eEventSessionResult, E2eEventSessionState, E2eEventSessionStatus, build_info,
    engine_binary::PinnedReplayCompanion, execution_identity, policy_evidence,
    status_e2e_event_session,
};
use uuid::Uuid;

use super::{
    SettledWorkStatus, TargetRetryStatus, attempt_fields, configuration_action, entry_status,
    execution_failure, historical_status, recording_retry::RetryInputs, switch_action,
};
use crate::event_session::admission::CurrentAttempt;
use crate::event_session::workflow::{
    needs_round_sync, require_round, round_recording, sync_round,
};
use crate::{
    handoff::{
        AssignmentDetail,
        coordinator::{ActionContext, Coordinator, Decision, Publication},
    },
    print_json,
    round::{Repository, Round, RoundInspectionCache, RoundLock, StatusDecisions},
};

pub(crate) fn watch_timeout(value: &str) -> Result<Duration, String> {
    value
        .strip_suffix('s')
        .unwrap_or(value)
        .parse::<u32>()
        .map(|v| Duration::from_secs(v.into()))
        .map_err(|_| "use a nonnegative number of seconds, such as 30s".into())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn show(
    root: &Path,
    id: Option<&str>,
    key: Option<&str>,
    attempt: Option<Uuid>,
    full: bool,
    pretty: bool,
    after: Option<&str>,
    wait: Duration,
) -> Result<()> {
    let start = tokio::time::Instant::now();
    let mut cache = RoundInspectionCache::default();
    let executable = if after.is_some() && !wait.is_zero() {
        let path = std::env::current_exe().context("locate the status executable")?;
        let metadata = fs::metadata(&path).context("inspect the status executable")?;
        Some((path, metadata))
    } else {
        None
    };
    loop {
        if let Some((path, original)) = &executable
            && fs::metadata(path).is_ok_and(|current| executable_replaced(original, &current))
        {
            // Re-evaluate the cursor using the newly installed engine. The old
            // process could otherwise publish a stale action after the update.
            return Err(Command::new(path)
                .args(watch_args(
                    std::env::args_os().skip(1).collect(),
                    wait.saturating_sub(start.elapsed()),
                ))
                .exec())
            .context("restart status with the updated engine");
        }
        let mut view = match Repository::load(root) {
            Ok(repo) if key.is_some() || attempt.is_some() => {
                let location = if key.is_some() && id.is_some() {
                    None
                } else {
                    repo.inspect_round_location(id)?
                };
                return print_json(
                    &historical_status(&repo, location.as_ref(), id, key, attempt)?,
                    pretty,
                );
            }
            Ok(repo) => coordinator_snapshot_in_watch(
                &repo,
                id,
                if full {
                    AssignmentDetail::Full
                } else {
                    AssignmentDetail::Summary
                },
                &mut cache,
            )?,
            Err(error) => {
                let Some(action) = configuration_action(root)? else {
                    return Err(error);
                };
                entry_cursor(
                    json!({"recording_id":id,"action":action,"state":null,"engine_revision":build_info::ENGINE_FINGERPRINT}),
                )
            }
        };
        if after.is_none() || after != view["action_cursor"].as_str() {
            return print_json(&view, pretty);
        }
        let remaining = wait.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            if !view["action"].is_null() {
                view["watch"] = json!({"reason":"unchanged_action","command":["status"]});
            }
            view["action"] = Value::Null;
            view["timed_out"] = json!(true);
            return print_json(&view, pretty);
        }
        tokio::time::sleep(remaining.min(Duration::from_secs(1))).await;
    }
}

fn executable_replaced(original: &fs::Metadata, current: &fs::Metadata) -> bool {
    (original.dev(), original.ino()) != (current.dev(), current.ino())
}

fn watch_args(mut args: Vec<OsString>, remaining: Duration) -> Vec<OsString> {
    let wait = format!("--wait={}", remaining.as_secs());
    if let Some(index) = args.iter().position(|arg| arg == "--wait") {
        args.splice(index..index + 2, [wait.into()]);
    } else if let Some(index) = args
        .iter()
        .position(|arg| arg.as_encoded_bytes().starts_with(b"--wait="))
    {
        args[index] = wait.into();
    } else {
        let index = args
            .iter()
            .position(|arg| arg == "--")
            .unwrap_or(args.len());
        args.insert(index, wait.into());
    }
    args
}

fn entry_cursor(mut view: Value) -> Value {
    check_replay_installation(&mut view["action"]);
    view["action_cursor"] = json!(policy_evidence::digest(view.to_string().as_bytes()));
    view
}

fn check_replay_installation(action: &mut Value) {
    if action["kind"] == "advance_required"
        && let Err(error) = PinnedReplayCompanion::load(build_info::ENGINE_FINGERPRINT)
    {
        *action = json!({
            "kind":"engine_update_required",
            "summary":"Install matching be-replay and traffic-e2e binaries.",
            "details":{"reason":"incomplete_engine_installation", "error":format!("{error:#}")}
        });
    }
}

pub(crate) fn coordinator_snapshot(
    repo: &Repository,
    id: Option<&str>,
    detail: AssignmentDetail,
) -> Result<Value> {
    coordinator_snapshot_in_watch(repo, id, detail, &mut RoundInspectionCache::default())
}

fn coordinator_snapshot_in_watch(
    repo: &Repository,
    id: Option<&str>,
    detail: AssignmentDetail,
    cache: &mut RoundInspectionCache,
) -> Result<Value> {
    execution_identity::with_repository_cache(|| coordinator_snapshot_once(repo, id, detail, cache))
}

fn coordinator_snapshot_once(
    repo: &Repository,
    id: Option<&str>,
    detail: AssignmentDetail,
    cache: &mut RoundInspectionCache,
) -> Result<Value> {
    // Entry and preview reads must not initialize round storage.
    if !repo.has_round_snapshot()? {
        return Ok(entry_cursor(entry_status(repo, id, false)?));
    }
    let lock = repo.lock_round_for_update()?;
    if detail == AssignmentDetail::Summary
        && let Some(view) = projected_snapshot(repo, &lock, id)?
    {
        return Ok(view);
    }
    let (location, switching) = match repo.inspect_round(id, cache) {
        Ok(selected) => selected,
        Err(error) => {
            // A lost legacy index blocks dispatch, but the session still owns
            // authoritative progress. Never issue receipts against partial data.
            let Some(missing) = error.downcast_ref::<crate::round::MissingCaseIndex>() else {
                return Err(error);
            };
            if detail != AssignmentDetail::Summary {
                return Err(error);
            }
            let Some(location) = repo.inspect_round_location(id)? else {
                return Err(error);
            };
            let recording = location.load_recording(repo)?;
            let status = status_e2e_event_session(
                &repo.root,
                &recording.root,
                Some(&location.run_key),
                None,
            )?;
            let mut view = attempt_fields(&status, &recording, AssignmentDetail::Summary);
            view["recording_id"] = json!(recording.id);
            view["branch"] = json!(repo.branch);
            view["state"] = json!(status.state);
            view["action"] = Value::Null;
            view["warning"] = json!({"kind": "missing_case_index", "path": missing.0});
            return Ok(entry_cursor(view));
        }
    };
    let Some(mut round) = location else {
        return Ok(entry_cursor(entry_status(repo, id, switching)?));
    };
    if switching {
        return Ok(entry_cursor(
            json!({"recording_id":round.recording_id,"branch":repo.branch,"action":switch_action(&round.recording_id)}),
        ));
    }
    let recording = round_recording(repo, &round, id)?;
    if round
        .workflow
        .timer_review
        .as_ref()
        .is_some_and(|review| review.publishing())
    {
        round = crate::event_session::timer_review::delivery::finish(repo, &lock, round)?;
    }
    let attempts = CurrentAttempt::load(repo, &round, &recording)?;
    let status = &attempts.latest;
    let config = if status.state == E2eEventSessionState::Running {
        None
    } else {
        configuration_action(&repo.root)?
    };
    if config.is_none() && needs_round_sync(&round, attempts.observations(), &repo.head) {
        round = sync_round(repo, &lock, round, &recording, attempts.observations())?;
    }
    let (state, raw, retry_inputs) = if let Some(action) = config {
        (json!(status.state), action, None)
    } else {
        let retry_inputs = RetryInputs::observe(repo, &round, status).unwrap_or_else(|error| {
            tracing::debug!(%error, "could not sample Replay retry inputs");
            None
        });
        let action = attempts.action(repo, &round)?;
        (action.state, action.output, retry_inputs)
    };
    let mut view = attempt_fields(status, &recording, detail);
    let publication = publish_round_action(
        repo,
        &lock,
        &mut round,
        &raw,
        status,
        detail == AssignmentDetail::Summary,
        retry_inputs,
    )?;
    view["branch"] = json!(round.branch);
    view["recording_id"] = json!(recording.id);
    view["state"] = state;
    if detail == AssignmentDetail::Full {
        view["action"] = raw;
        round.workflow.attach_handoff(&mut view, detail);
        let diagnostic = view["action"].take();
        view["handoff"]["workflow_action"] = diagnostic;
        view.as_object_mut().unwrap().remove("parallel_actions");
    }
    crate::handoff::guidance::guide(&mut view, round.workflow.case_progress().as_ref());
    publication.attach(&mut view);
    cache.retain(round);
    Ok(view)
}

fn running_without_failure(status: &E2eEventSessionStatus) -> bool {
    status.state == E2eEventSessionState::Running
        && status
            .attempt
            .as_ref()
            .is_some_and(|attempt| attempt.error.is_none() && attempt.events.failure.is_none())
}

fn projected_snapshot(
    repo: &Repository,
    lock: &RoundLock,
    id: Option<&str>,
) -> Result<Option<Value>> {
    let Some(mut checkpoint) = repo.status_checkpoint(id)? else {
        return Ok(None);
    };
    let location = checkpoint.location();
    let recording = location.load_recording(repo)?;
    let status =
        status_e2e_event_session(&repo.root, &recording.root, Some(&location.run_key), None)?;
    let decision = if running_without_failure(&status) {
        Decision::worker(checkpoint.next_worker())
    } else if status.state == E2eEventSessionState::Running
        || execution_failure(&status).is_some_and(E2eEventSessionResult::failed_before_playback)
    {
        return Ok(None);
    } else if let Some(action) = configuration_action(&repo.root)? {
        // This action overrides workflow decisions, including round sync.
        Decision::Action(action)
    } else if let Some(work) = &checkpoint.settled_work
        && let Ok(Some(intent)) = work.intent(repo, &recording.id, &status)
    {
        intent.resolve(&checkpoint.coordinator, || checkpoint.next_worker())
    } else if let Some(retry) = &checkpoint.target_retry
        && let Ok(Some(action)) = retry.action(repo, &recording.id, &status)
    {
        Decision::Action(action)
    } else {
        return Ok(None);
    };

    let mut view = attempt_fields(&status, &recording, AssignmentDetail::Summary);
    let run_key = location.run_key.clone();
    let (publication, changed) = prepare_action(
        &mut checkpoint.coordinator,
        decision,
        &status,
        &ActionContext {
            branch: repo.branch.as_deref().context("missing active branch")?,
            recording_id: &recording.id,
            run_key: &run_key,
            attempt: status.attempt.as_ref().map(|a| a.attempt_id.as_str()),
            head: &repo.head,
        },
    )?;
    if changed {
        repo.publish_checkpoint_actions(lock, &checkpoint)?;
    }
    view["branch"] = json!(repo.branch);
    view["recording_id"] = json!(recording.id);
    view["state"] = json!(status.state);
    crate::handoff::guidance::guide(&mut view, checkpoint.case_progress());
    publication.attach(&mut view);
    Ok(Some(view))
}

pub(in crate::event_session) fn publish_action(
    repo: &Repository,
    lock: &RoundLock,
    round: &mut Round,
    raw: &Value,
    status: &E2eEventSessionStatus,
) -> Result<Publication> {
    publish_round_action(repo, lock, round, raw, status, false, None)
}

fn publish_round_action(
    repo: &Repository,
    lock: &RoundLock,
    round: &mut Round,
    raw: &Value,
    status: &E2eEventSessionStatus,
    refresh_checkpoint: bool,
    retry_inputs: Option<RetryInputs>,
) -> Result<Publication> {
    let decision = round.workflow.coordinator_action(raw);
    let (publication, changed) = prepare_action(
        &mut round.workflow.coordinator,
        decision,
        status,
        &ActionContext {
            branch: &round.branch,
            recording_id: &round.recording_id,
            run_key: &round.run_key,
            attempt: status.attempt.as_ref().map(|a| a.attempt_id.as_str()),
            head: &repo.head,
        },
    )?;
    if !changed && !refresh_checkpoint {
        return Ok(publication);
    }
    // Publish the summary alongside a new cursor even when the caller
    // requested the full view or has just finished running the attempt.
    let target_retry = TargetRetryStatus::capture(repo, round, status, raw, retry_inputs)
        .unwrap_or_else(|error| {
            tracing::debug!(%error, "could not cache the Target retry decision");
            None
        });
    let settled_work =
        SettledWorkStatus::capture(repo, round, status, raw).unwrap_or_else(|error| {
            tracing::debug!(%error, "could not cache the Replay work decision");
            None
        });
    let decisions = StatusDecisions {
        target_retry: target_retry.as_ref(),
        settled_work: settled_work.as_ref(),
    };
    if changed {
        repo.publish_actions(lock, round, decisions)?;
    } else if (running_without_failure(status) || !decisions.is_empty())
        && let Err(error) = repo.publish_actions(lock, round, decisions)
    {
        tracing::debug!(%error, "could not refresh Replay action checkpoint");
    }
    Ok(publication)
}

fn prepare_action(
    coordinator: &mut Coordinator,
    mut decision: Decision,
    status: &E2eEventSessionStatus,
    context: &ActionContext<'_>,
) -> Result<(Publication, bool)> {
    if let Decision::Action(action) = &mut decision {
        check_replay_installation(action);
    }
    if status.state == E2eEventSessionState::Running {
        decision = decision.during_replay();
    }
    let changed = coordinator.publish(context, &decision)?;
    Ok((
        Publication {
            decision,
            cursor: coordinator.cursor(),
        },
        changed,
    ))
}

pub(crate) fn task_detail(
    root: &Path,
    id: Option<&str>,
    task_id: &str,
    case_cursor: Option<&str>,
    pretty: bool,
) -> Result<()> {
    let repo = Repository::load(root)?;
    let round = require_round(&repo)?;
    let recording = round_recording(&repo, &round, id)?;
    let attempts = CurrentAttempt::load(&repo, &round, &recording)?;
    let status = attempts.handoff();
    let query = crate::handoff::CaseQuery {
        assignment: task_id,
        recording: &recording.id,
        run_key: &round.run_key,
        attempt: status.attempt.as_ref().map(|a| a.attempt_id.as_str()),
    };
    let mut task = round.workflow.assignment_detail(&query, case_cursor)?;
    if task.is_none() {
        let action = attempts.action(&repo, &round)?;
        let raw = if action.output["details"]["task"]["task_id"] == task_id {
            action.output
        } else {
            let other = status
                .attempt
                .as_ref()
                .and_then(|attempt| {
                    round
                        .workflow
                        .lookahead_delivery_task(&round.run_key, &attempt.attempt_id)
                })
                .filter(|t| t.id() == task_id)
                .context("unknown or stale task for this recording")?;
            round.workflow.task_action(&other)
        };
        let mut detail = json!({"action":raw});
        round
            .workflow
            .attach_handoff(&mut detail, AssignmentDetail::Full);
        let mut data = detail["action"]["details"]["task"].take();
        if data["requirement"] == "lookahead_ownership_required"
            && let Some(disputes) = round.workflow.ownership_disputes()
        {
            data["ownership_disputes"] = disputes;
        }
        if data["requirement"] == "integration_required" {
            data["guide"] = round.workflow.integration_guide(&data);
            for key in ["fixes", "rule_plans"] {
                if let Some(value) = detail["handoff"].get(key) {
                    data[key] = value.clone();
                }
            }
        }
        task = Some(data);
    }
    let task = task.context("unknown task")?;
    let mut view = json!({"recording_id":recording.id,"branch":round.branch,"target_commit":repo.head,
        "attempt_id":status.attempt.as_ref().map(|a| &a.attempt_id), "task":task});
    if case_cursor.is_some() {
        return print_json(&view, pretty);
    }
    if let Some(attempt) = &status.attempt {
        if let Some(failure) =
            super::attach_evidence(&mut view, &recording.id, attempt, AssignmentDetail::Full)
        {
            failure.attach_assignment_inputs(
                &mut view["task"],
                &recording.id,
                attempt,
                &round.workflow,
            )?;
        }
        super::super::findings::attach_assignment(
            &mut view["task"],
            &recording.id,
            attempt,
            round.workflow.active_failure_attempt(),
        );
    }
    crate::handoff::guidance::guide(&mut view, round.workflow.case_progress().as_ref());
    print_json(&view, pretty)
}

#[cfg(test)]
mod tests {
    use super::*;
    use traffic_e2e::E2eEventSessionPhase::*;

    #[test]
    fn active_attempts_with_deferred_findings_share_the_projected_status() {
        use super::super::tests::attempt;

        for phase in [
            PreparingReplay,
            Building,
            StartingTarget,
            Replaying,
            Finalizing,
            Complete,
        ] {
            let mut status = E2eEventSessionStatus {
                attempts: None,
                state: E2eEventSessionState::Running,
                progress: None,
                attempt: Some(attempt(phase, None)),
                previous_events: None,
                previous_attempt: None,
                previous_replay_attempt: None,
            };
            assert!(running_without_failure(&status));
            status.state = E2eEventSessionState::Passed;
            assert!(!running_without_failure(&status));
            status.state = E2eEventSessionState::Running;
            status.attempt.as_mut().unwrap().events.deferred_findings = Some(
                serde_json::from_value(json!({
                    "first_sequence":4, "count":1, "retained":1, "bytes":96, "evidence":"findings.jsonl"
                }))
                .unwrap(),
            );
            assert!(running_without_failure(&status));
            let view = attempt_fields(
                &status,
                &crate::round::Recording {
                    id: "recording".into(),
                    root: ".".into(),
                    identity: String::new(),
                },
                AssignmentDetail::Summary,
            );
            assert_eq!(view["response_repairs"]["count"], 1);
            status.attempt.as_mut().unwrap().events.failure =
                Some(json!({"reason":"request mismatch"}));
            assert!(!running_without_failure(&status));
        }
    }

    #[test]
    fn restarted_watch_preserves_its_cursor_and_remaining_wait() {
        let prefix = [
            "--target-root",
            "/tmp/a target",
            "status",
            "--after",
            "cursor",
        ];
        for wait_args_input in [&[][..], &["--wait", "30s"], &["--wait=30s"]] {
            let args = prefix
                .iter()
                .chain(wait_args_input)
                .map(OsString::from)
                .collect();
            assert_eq!(
                watch_args(args, Duration::from_millis(4500)),
                [prefix.as_slice(), &["--wait=4"]].concat()
            );
        }
    }
}
