use std::{fs, process::Command};

use traffic_e2e::replay::report::writer::{policy_inference_path, policy_inference_preview_path};

use super::{tests::attempt, *};
use crate::handoff::{Receipt, Registration};

fn git(root: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(root)
        .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

pub(super) fn fixture(root: &Path, passed: bool) -> (Repository, Round, E2eEventSessionResult) {
    git(root, &["init", "-qb", "work"]);
    fs::write(root.join(".gitignore"), "/.traffic-e2e/local/\n").unwrap();
    git(root, &["add", ".gitignore"]);
    git(root, &["commit", "-qm", "candidate"]);
    let head = git(root, &["rev-parse", "HEAD"]);
    let repo = Repository {
        root: root.to_owned(),
        branch: Some("work".into()),
        pr_base: "main".into(),
        quality_check: "cargo-clippy".into(),
        head,
    };
    let round = serde_json::from_value(json!({
        "branch":"work", "pr_base":"main", "base_commit":repo.head,
        "recording_id":"recording", "recording_identity":"sealed", "run_key":"fixture",
        "workflow":{}
    }))
    .unwrap();
    let mut attempt = if passed {
        attempt(E2eEventSessionPhase::Complete, None)
    } else {
        attempt(
            E2eEventSessionPhase::Replaying,
            Some(json!({"reason":"mismatch","expected":{"sequence":10}})),
        )
    };
    let directory = traffic_e2e::internal_runtime::root(root).join(&attempt.attempt_id);
    fs::create_dir_all(&directory).unwrap();
    attempt.progress = directory.join("event-progress.json");
    attempt.report = directory.join("replay-report.json");
    attempt.target_commit = Some(repo.head.clone());
    attempt.target_inputs = Some(execution_identity::repository_fingerprint(root).unwrap());
    attempt.passed = passed;
    attempt.events.complete = passed;
    (repo, round, attempt)
}

fn write_trace(path: &Path, pointers: &[&str]) {
    let entries: Vec<_> = pointers.iter().map(|pointer| {
        json!({"rule":"builtin.identity", "pointer":pointer, "codec":"json", "sequence":7})
    }).collect();
    fs::write(
        path,
        json!({"entries":entries, "truncated":false}).to_string(),
    )
    .unwrap();
}

fn action(
    repo: &Repository,
    round: &Round,
    state: E2eEventSessionState,
    attempt: &E2eEventSessionResult,
) -> AttemptAction {
    attempt_action(repo, round, state, Some(attempt), None).unwrap()
}

#[test]
fn committed_reviewed_policy_can_extend_a_registered_candidate() {
    let target = tempfile::tempdir().unwrap();
    let (mut repo, _, _) = fixture(target.path(), false);
    let candidate = repo.head.clone();
    let path = repo.root.join(REVIEWED_POLICY_PATH);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, "version: 2\nrequest_matching: {}\n").unwrap();
    git(&repo.root, &["add", "."]);
    git(&repo.root, &["commit", "-qm", "reviewed policy"]);
    repo.head = git(&repo.root, &["rev-parse", "HEAD"]);
    let advance = registered_candidate_action(&repo, &candidate).unwrap();
    assert_eq!(advance["kind"], "advance_required");
    assert_eq!(advance["details"]["candidate_commit"], candidate);
    assert_eq!(advance["details"]["target_commit"], repo.head);

    fs::write(repo.root.join("target.rs"), "// code changed\n").unwrap();
    git(&repo.root, &["add", "."]);
    git(&repo.root, &["commit", "-qm", "code change"]);
    repo.head = git(&repo.root, &["rev-parse", "HEAD"]);
    let restore = registered_candidate_action(&repo, &candidate).unwrap();
    assert_eq!(restore["kind"], "restore_candidate");
}

#[test]
fn engine_failure_requires_engine_recovery_before_target_analysis() {
    let target = tempfile::tempdir().unwrap();
    let (repo, round, mut attempt) = fixture(target.path(), false);
    write_trace(&policy_inference_path(&attempt.report), &["/id"]);
    attempt.events.failure = Some(json!({
        "expected":{"sequence":10}, "origin":"engine", "reason":"cannot prepare response"
    }));
    attempt.engine_revision = Some(build_info::ENGINE_FINGERPRINT.into());
    let failed = action(&repo, &round, E2eEventSessionState::Failed, &attempt);
    assert!(failed.task.is_none());
    assert_eq!(failed.output["kind"], "engine_update_required");
    assert_eq!(failed.output["details"]["reason"], "replay_engine_failure");
    assert_eq!(
        failed.output["details"]["retry_blocked_by"],
        "current_engine"
    );

    attempt.engine_revision = Some("older-engine".into());
    let retry = action(&repo, &round, E2eEventSessionState::Failed, &attempt);
    assert!(retry.task.is_none());
    assert_eq!(retry.output["kind"], "advance_required");
    assert_eq!(retry.output["details"]["reason"], "engine_changed");
    assert_eq!(retry.output["command"], json!(["run"]));
}

#[test]
fn an_engine_retry_remains_available_until_the_engine_records_an_attempt() {
    let target = tempfile::tempdir().unwrap();
    let (repo, mut round, mut failure) = fixture(target.path(), false);
    failure.engine_revision = Some("older-engine".into());
    failure.events.failure = Some(json!({
        "expected":{"sequence":10}, "origin":"engine", "reason":"cannot prepare response"
    }));
    assert!(round.note_engine_attempt(&failure));
    let retry = action(&repo, &round, E2eEventSessionState::Failed, &failure);
    assert_eq!(retry.output["kind"], "advance_required");

    let mut retry_attempt = failure.clone();
    retry_attempt.attempt_id = uuid::Uuid::new_v4().simple().to_string();
    retry_attempt.engine_revision = Some(build_info::ENGINE_FINGERPRINT.into());
    assert!(round.note_engine_attempt(&retry_attempt));
    let blocked = action(&repo, &round, E2eEventSessionState::Failed, &failure);
    assert_eq!(
        blocked.output["details"]["retry_blocked_by"],
        "engine_already_tried"
    );
}

#[test]
fn an_observed_http_engine_gap_can_retry_before_the_window_is_confirmed() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, mut round, mut failed) = fixture(target.path(), false);
    failed.engine_revision = Some("older-engine".into());
    failed.events.last_sequence = Some(9);
    failed.events.deferred_http_header_findings = Some(serde_json::from_value(json!({
        "first_sequence":8,"count":1,"retained":1,"evidence":"headers.jsonl"
    }))?);
    let mut workflow = json!({
        "failure":{"attempt_id":failed.attempt_id,"seq":8},
        "window":{"from_seq":6,"through_seq":20,"coverage":{
            "required":[7,8,10,15],"unconfirmed":[7,8,10,15]
        }},
        "owners":{"8":{"group":"startup","scope":"startup","seq":8}},
        "groups":{"gaps":[{"gap":{
            "group":"startup","assignment_id":Uuid::nil().simple(),
            "sequences":[8],"evidence":"The matcher claimed another HTTP request's headers.",
            "engine_revision":failed.engine_revision,
            "attempt":{"id":Uuid::new_v4().simple()}
        }}]}
    });
    round.workflow = serde_json::from_value(workflow.clone())?;
    let next = |round: &Round| action(&repo, round, E2eEventSessionState::Failed, &failed).output;
    assert_ne!(next(&round)["kind"], "advance_required");

    workflow["groups"]["gaps"][0]["gap"]["attempt"]["id"] = json!(failed.attempt_id);
    round.workflow = serde_json::from_value(workflow)?;
    let before = serde_json::to_value(&round.workflow)?;
    let retry = next(&round);
    assert_eq!(retry["kind"], "advance_required");
    assert_eq!(retry["details"]["reason"], "engine_changed");
    assert_eq!(retry["details"]["seq"], 8);
    assert_eq!(serde_json::to_value(&round.workflow)?, before);

    let mut tried = failed.clone();
    tried.engine_revision = Some(build_info::ENGINE_FINGERPRINT.into());
    assert!(round.note_engine_attempt(&tried));
    assert_ne!(next(&round)["kind"], "advance_required");
    Ok(())
}

#[test]
fn upgraded_engine_can_retry_a_prefix_regression_without_a_gap_receipt() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, mut round, mut failed) = fixture(target.path(), false);
    failed.engine_revision = Some("older-engine".into());
    failed.events.last_sequence = Some(9);
    failed.events.failure = Some(json!({
        "expected":{"sequence":10,"kind":"request","dependency_sequence":10},
        "reason":"next recorded dependency request timed out"
    }));
    write_trace(&policy_inference_path(&failed.report), &["/id"]);
    round.workflow = serde_json::from_value(json!({
        "failure":{"attempt_id":failed.attempt_id,"seq":10},
        "window":{"from_seq":15,"through_seq":20,"coverage":{
            "required":[15,16],"unconfirmed":[15,16]
        }},
        "owners":{"10":{"group":"startup","scope":"startup","seq":10}}
    }))?;

    let next = |round: &Round| action(&repo, round, E2eEventSessionState::Failed, &failed);
    let before = serde_json::to_value(&round.workflow)?;
    let retry = next(&round);
    assert!(retry.task.is_none());
    assert_eq!(retry.output["kind"], "advance_required");
    assert_eq!(retry.output["details"]["reason"], "engine_changed");
    assert_eq!(retry.output["details"]["seq"], 10);
    assert_eq!(serde_json::to_value(&round.workflow)?, before);

    let mut tried = failed.clone();
    tried.attempt_id = Uuid::new_v4().simple().to_string();
    tried.engine_revision = Some(build_info::ENGINE_FINGERPRINT.into());
    assert!(round.note_engine_attempt(&tried));
    assert_ne!(next(&round).output["kind"], "advance_required");
    Ok(())
}

#[test]
fn a_verified_diagnostic_prefix_can_retry_before_later_confirmations() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, mut round, failed) = fixture(target.path(), false);
    let mut workflow = json!({
        "failure":{"attempt_id":failed.attempt_id,"seq":10},
        "window":{"from_seq":9,"through_seq":20,"coverage":{
            "required":[10,12,15],"unconfirmed":[10,12,15]
        }},
        "replay_retry":{
            "failed_attempt":failed.attempt_id,
            "diagnostic_attempt":Uuid::new_v4().simple(),
            "diagnostic_run_key":"verified-prefix",
            "target_commit":failed.target_commit,
            "target_inputs":failed.target_inputs,
            "target_image":"verified-image",
            "group":"startup",
            "seq":10,
            "checks":["Diagnostic matched the failed sequence with the same inputs."]
        }
    });
    round.workflow = serde_json::from_value(workflow.clone())?;
    let before = serde_json::to_value(&round.workflow)?;
    let next = |round: &Round| action(&repo, round, E2eEventSessionState::Failed, &failed).output;
    let retry = next(&round);
    assert_eq!(retry["kind"], "advance_required");
    assert_eq!(retry["details"]["reason"], "diagnostic_prefix_verified");
    assert_eq!(serde_json::to_value(&round.workflow)?, before);

    workflow["window"]["coverage"]["required"] = json!([9, 10, 12, 15]);
    workflow["window"]["coverage"]["unconfirmed"] = json!([9, 10, 12, 15]);
    round.workflow = serde_json::from_value(workflow)?;
    assert_ne!(next(&round)["kind"], "advance_required");
    Ok(())
}

#[test]
fn legacy_session_output_timeout_retries_on_the_upgraded_engine() {
    let target = tempfile::tempdir().unwrap();
    let (repo, round, mut attempt) = fixture(target.path(), false);
    write_trace(&policy_inference_path(&attempt.report), &["/id"]);
    attempt.events.failure = Some(json!({
        "expected":{"sequence":10, "kind":"message", "dependency_sequence":10},
        "reported_sequence":4,
        "reason":"recorded output sequence wait timed out",
    }));
    attempt.engine_revision = Some("older-engine".into());

    let retry = action(&repo, &round, E2eEventSessionState::Failed, &attempt);
    assert_eq!(retry.output["kind"], "advance_required");
    assert_eq!(retry.output["details"]["reason"], "engine_changed");
    assert_eq!(retry.output["command"], json!(["run"]));
    assert!(retry.task.is_none());
    assert_eq!(mismatch_sequence(&attempt), None);
    assert_eq!(json!(failure_view(&attempt))["origin"], "engine");
}

#[test]
fn legacy_response_inference_limit_does_not_open_target_work() {
    let target = tempfile::tempdir().unwrap();
    let (repo, round, mut attempt) = fixture(target.path(), false);
    attempt.events.failure = Some(json!({
        "expected":{"sequence":10, "kind":"primary_response_end"},
        "reason":"policy inference exceeds its bounded Source inventory",
    }));
    attempt.engine_revision = Some("older-engine".into());
    assert_eq!(mismatch_sequence(&attempt), None);
    let retry = action(&repo, &round, E2eEventSessionState::Failed, &attempt);
    assert!(retry.task.is_none());
    assert_eq!(retry.output["kind"], "advance_required");
    assert_eq!(retry.output["details"]["reason"], "engine_changed");
}

#[test]
fn retry_for_legacy_response_evidence_waits_for_other_window_work() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, mut round, mut attempt) = fixture(target.path(), false);
    attempt.events.failure = Some(json!({
        "expected":{"sequence":10, "kind":"primary_response_end"},
        "reason":"Target primary HTTP response differs (1 differences)",
    }));
    attempt.engine_revision = Some("older-engine".into());
    let workflow = |required| {
        serde_json::from_value(json!({
            "failure":{"attempt_id":attempt.attempt_id,"seq":10},
            "window":{"from_seq":9,"through_seq":20,"coverage":{"required":required}},
            "owners":{"10":{"group":"startup","scope":"startup","seq":10}}
        }))
    };
    round.workflow = workflow(json!([10, 11]))?;
    let blocked = action(&repo, &round, E2eEventSessionState::Failed, &attempt);
    assert_ne!(blocked.output["kind"], "advance_required");

    round.workflow = workflow(json!([10]))?;
    let retry = action(&repo, &round, E2eEventSessionState::Failed, &attempt);
    assert_eq!(retry.output["kind"], "advance_required");
    assert_eq!(retry.output["details"]["reason"], "engine_changed");
    assert_eq!(retry.output["details"]["pending_engine_gaps"], 0);

    attempt.engine_revision = Some(build_info::ENGINE_FINGERPRINT.into());
    let blocked = action(&repo, &round, E2eEventSessionState::Failed, &attempt);
    assert_ne!(blocked.output["kind"], "advance_required");
    Ok(())
}

#[test]
fn changed_timer_plan_retries_a_reported_gap_once_on_the_same_candidate() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (mut repo, mut round, mut attempt) = fixture(target.path(), false);
    attempt.engine_revision = Some(build_info::ENGINE_FINGERPRINT.into());
    round.workflow = serde_json::from_value(json!({
        "failure":{"attempt_id":attempt.attempt_id,"seq":10},
        "window":{"from_seq":9,"through_seq":20,"coverage":{"required":[10]}},
        "owners":{"10":{"group":"startup","scope":"startup","seq":10}},
        "groups":{"gaps":[{"gap":{"group":"startup","assignment_id":Uuid::nil().simple(),
            "sequences":[10],"evidence":"Recorded probe missed its timer anchor."}}]}
    }))?;
    let next = |repo: &Repository, attempt: &E2eEventSessionResult| {
        action(repo, &round, E2eEventSessionState::Failed, attempt).output
    };
    assert_eq!(next(&repo, &attempt)["kind"], "engine_update_required");
    let local = repo.root.join(".traffic-e2e/local");
    fs::write(local.join("timer-plan-other.json"), b"{}")?;
    assert_eq!(next(&repo, &attempt)["kind"], "engine_update_required");
    let trace = policy_inference_path(&attempt.report);
    write_trace(&trace, &["/id"]);
    assert_eq!(
        next(&repo, &attempt)["details"]["task"]["requirement"],
        "policy_review_required"
    );
    fs::write(local.join("timer-plan-recording.json"), br#"{"cases":{}}"#)?;
    assert_eq!(
        next(&repo, &attempt)["details"]["reason"],
        "timer_plan_changed"
    );
    fs::remove_file(trace)?;
    let initial_head = repo.head.clone();
    fs::write(repo.root.join("target.rs"), "fn change() {}")?;
    git(&repo.root, &["add", "target.rs"]);
    git(&repo.root, &["commit", "-qm", "new Target code"]);
    repo.head = git(&repo.root, &["rev-parse", "HEAD"]);
    assert_eq!(
        next(&repo, &attempt)["details"]["reason"],
        "target_code_changed"
    );
    repo.head = initial_head;
    attempt.timer_plan_fingerprint =
        execution_identity::session_timer_plan_fingerprint(&repo.root, &round.recording_id)?;
    assert_eq!(next(&repo, &attempt)["kind"], "engine_update_required");
    Ok(())
}

#[test]
fn changed_timer_plan_retries_the_failure_before_later_confirmations() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, mut round, mut failed) = fixture(target.path(), false);
    failed.engine_revision = Some(build_info::ENGINE_FINGERPRINT.into());
    let gap = |seq| {
        json!({
            "group":"startup","assignment_id":Uuid::nil().simple(),
            "sequences":[seq],"evidence":"The recording requires a local wait point.",
            "engine_revision":failed.engine_revision
        })
    };
    let workflow = json!({
        "failure":{"attempt_id":failed.attempt_id,"seq":10},
        "window":{"from_seq":9,"through_seq":20,"coverage":{"required":[10,12,13]}},
        "owners":{
            "10":{"group":"startup","scope":"startup","seq":10},
            "12":{"group":"startup","scope":"startup","seq":12}
        },
        "groups":{"gaps":[{"gap":gap(10),"dismissed":[10]},{"gap":gap(12)}]}
    });
    round.workflow = serde_json::from_value(workflow.clone())?;
    let next = |round: &Round, attempt: &E2eEventSessionResult| {
        action(&repo, round, E2eEventSessionState::Failed, attempt).output
    };
    assert_ne!(next(&round, &failed)["kind"], "advance_required");

    fs::write(
        repo.root.join(".traffic-e2e/local/timer-plan-recording.json"),
        br#"{"cases":{"session":[{"site":"access","stream":"6","occurrence":1,"consumed_through":0,"before_request":9}]}}"#,
    )?;
    let retry = next(&round, &failed);
    assert_eq!(retry["kind"], "advance_required");
    assert_eq!(retry["details"]["reason"], "timer_plan_changed");
    assert_eq!(retry["details"]["seq"], 10);

    let mut unreported = workflow.clone();
    unreported["groups"]["gaps"] = json!([]);
    round.workflow = serde_json::from_value(unreported)?;
    assert_eq!(
        next(&round, &failed)["details"]["reason"],
        "timer_plan_changed"
    );

    round.workflow = serde_json::from_value(workflow)?;
    failed.timer_plan_fingerprint =
        execution_identity::session_timer_plan_fingerprint(&repo.root, &round.recording_id)?;
    assert_ne!(next(&round, &failed)["kind"], "advance_required");
    Ok(())
}

#[test]
fn changed_primary_dispatch_retries_the_frontier_and_keeps_later_confirmations_pending()
-> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, mut round, mut failed) = fixture(target.path(), false);
    failed.engine_revision = Some(build_info::ENGINE_FINGERPRINT.into());
    let gap = |seq| {
        json!({"gap":{
            "group":"startup","assignment_id":Uuid::nil().simple(),
            "sequences":[seq],"evidence":"Concurrent primaries need a dispatch boundary.",
            "engine_revision":failed.engine_revision,
            "attempt":{
                "id":failed.attempt_id,"target_commit":failed.target_commit,
                "target_inputs":failed.target_inputs
            }
        }})
    };
    let workflow = json!({
        "failure":{"attempt_id":failed.attempt_id,"seq":10},
        "window":{"from_seq":9,"through_seq":20,"coverage":{
            "required":[10,12,13], "unconfirmed":[10,12,13]
        }},
        "owners":{
            "10":{"group":"startup","scope":"startup","seq":10},
            "12":{"group":"startup","scope":"startup","seq":12}
        },
        "groups":{"gaps":[gap(10),gap(12)]}
    });
    round.workflow = serde_json::from_value(workflow.clone())?;
    let next = |round: &Round| action(&repo, round, E2eEventSessionState::Failed, &failed).output;
    let frozen = failed.report.with_file_name("replay-primary-dispatch.json");
    fs::write(&frozen, b"")?;
    assert_eq!(next(&round)["kind"], "engine_update_required");

    let local = repo.root.join(".traffic-e2e/local");
    let timer = local.join("timer-plan-recording.json");
    fs::write(&timer, br#"{"cases":{}}"#)?;
    assert_eq!(next(&round)["details"]["reason"], "timer_plan_changed");
    fs::remove_file(timer)?;

    let dispatch = local.join("session-dispatch.json");
    let plan = br#"{"version":1,"recordings":{"recording":[{"primary":6,"before_request":10}]}}"#;
    fs::write(&dispatch, plan)?;
    let retry = next(&round);
    assert_eq!(retry["kind"], "advance_required");
    assert_eq!(retry["details"]["reason"], "primary_dispatch_plan_changed");
    assert_eq!(retry["details"]["seq"], 10);

    let mut unreported = workflow.clone();
    unreported["groups"]["gaps"] = json!([]);
    round.workflow = serde_json::from_value(unreported)?;
    assert_eq!(
        next(&round)["details"]["reason"],
        "primary_dispatch_plan_changed"
    );

    fs::write(&frozen, plan)?;
    let mut already_tried = failed.clone();
    already_tried.target_inputs = Some(execution_identity::repository_fingerprint(&repo.root)?);
    assert_ne!(
        action(&repo, &round, E2eEventSessionState::Failed, &already_tried).output["kind"],
        "advance_required"
    );

    round.workflow = serde_json::from_value(workflow)?;
    let mut retry = failed.clone();
    retry.attempt_id = Uuid::from_u128(2).simple().to_string();
    retry.target_inputs = Some("updated dispatch inputs".into());
    retry.events.last_sequence = Some(11);
    retry.events.expected = Some(json!({"sequence":12, "kind":"request"}));
    round.workflow.check_replayed_failures(&retry, 12)?;
    let progress = serde_json::to_value(&round.workflow)?;
    assert_eq!(progress["groups"]["gaps"][0]["dismissed"], json!([10]));
    assert!(progress["groups"]["gaps"][1].get("dismissed").is_none());
    assert_eq!(
        progress["window"]["coverage"]["unconfirmed"],
        json!([12, 13])
    );

    Ok(())
}

#[test]
fn changed_target_code_retries_a_failure_without_a_gap_report() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (mut repo, mut round, mut failed) = fixture(target.path(), false);
    failed.engine_revision = Some(build_info::ENGINE_FINGERPRINT.into());
    round.workflow = serde_json::from_value(json!({
        "failure":{"attempt_id":failed.attempt_id,"seq":10},
        "window":{"from_seq":9,"through_seq":20,"coverage":{"required":[10,12]}}
    }))?;
    let next = |repo: &Repository, attempt: &E2eEventSessionResult| {
        action(repo, &round, E2eEventSessionState::Failed, attempt).output
    };
    assert_ne!(next(&repo, &failed)["kind"], "advance_required");
    fs::write(repo.root.join("target.rs"), "fn repair() {}")?;
    assert_ne!(next(&repo, &failed)["kind"], "advance_required");
    git(&repo.root, &["add", "target.rs"]);
    git(&repo.root, &["commit", "-qm", "repair the Target"]);
    repo.head = git(&repo.root, &["rev-parse", "HEAD"]);

    let retry = next(&repo, &failed);
    assert_eq!(retry["kind"], "advance_required");
    assert_eq!(retry["details"]["reason"], "target_code_changed");
    assert_eq!(retry["details"]["target_commit"], repo.head);

    failed.target_commit = Some(repo.head.clone());
    failed.target_inputs = Some(execution_identity::repository_fingerprint(&repo.root)?);
    assert_ne!(next(&repo, &failed)["kind"], "advance_required");
    Ok(())
}

#[test]
fn legacy_early_request_timeout_retries_when_the_frontier_was_a_push() {
    let target = tempfile::tempdir().unwrap();
    let (repo, round, mut attempt) = fixture(target.path(), false);
    attempt.events.failure = Some(json!({
        "expected":{"sequence":10, "kind":"message", "dependency_sequence":10},
        "reason":"next recorded dependency request timed out",
    }));
    attempt.engine_revision = Some("older-engine".into());
    let retry = action(&repo, &round, E2eEventSessionState::Failed, &attempt);
    assert_eq!(retry.output["kind"], "advance_required");
    assert_eq!(retry.output["details"]["reason"], "engine_changed");
    assert_eq!(mismatch_sequence(&attempt), None);

    attempt.events.failure.as_mut().unwrap()["expected"]["kind"] = json!("request");
    assert_eq!(mismatch_sequence(&attempt), Some(10));
    assert_eq!(
        action(&repo, &round, E2eEventSessionState::Failed, &attempt).output["kind"],
        "dispatch_task"
    );
}

#[test]
fn preview_and_final_trace_share_one_registered_analyst_task() {
    let target = tempfile::tempdir().unwrap();
    let (repo, mut round, attempt) = fixture(target.path(), false);
    assert_eq!(
        action(&repo, &round, E2eEventSessionState::Running, &attempt).output["kind"],
        "wait_required"
    );
    write_trace(&policy_inference_preview_path(&attempt.report), &["/id"]);
    let running = action(&repo, &round, E2eEventSessionState::Running, &attempt);
    assert_eq!(running.output["kind"], "dispatch_task");
    assert_eq!(running.output["details"]["task"]["submission_ready"], false);
    let task_id = running.task.as_ref().unwrap().id().to_owned();
    let handle = "analyst-1".to_owned();
    let dispatch = serde_json::from_value::<Receipt>(json!({
        "kind":"task_dispatch", "task_id":task_id, "agent_handle":handle, "state":"started"
    }))
    .unwrap();
    round
        .workflow
        .report(
            &repo.root,
            &repo.head,
            Some(&attempt),
            None,
            running.task.as_ref(),
            dispatch,
        )
        .unwrap();

    write_trace(&policy_inference_path(&attempt.report), &["/id", "/result"]);
    let finished = action(&repo, &round, E2eEventSessionState::Failed, &attempt);
    assert_eq!(finished.output["kind"], "await_delivery");
    let details = &finished.output["details"]["task"];
    assert_eq!(details["task_id"], task_id);
    assert_eq!(details["agent_handle"], handle);
    assert_eq!(details["seq"], 10);
    assert_eq!(details["pending_indices"], json!([0, 1]));
    assert_eq!(details["submission_ready"], true);
    assert_ne!(
        details["evidence"],
        running.output["details"]["task"]["evidence"]
    );
    round
        .workflow
        .require_task_delivery(
            finished.task.as_ref().unwrap(),
            &Registration {
                task_id,
                agent_handle: handle,
            },
        )
        .unwrap();
}

fn check_assigned_policy(
    repo: &Repository,
    round: &mut Round,
    attempt: &E2eEventSessionResult,
) -> Result<()> {
    round.workflow.reserve_worktrees(|| Ok(1))?;
    let primary = attempt_action(
        repo,
        round,
        E2eEventSessionState::Passed,
        Some(attempt),
        None,
    )?;
    let mut status = json!({"action":primary.output});
    round
        .workflow
        .attach_handoff(&mut status, AssignmentDetail::Full);
    assert_eq!(status["action"]["kind"], "dispatch_required");
    let assignment = &status["handoff"]["assignments"][0]["assignment_id"];
    let finding = &status["handoff"]["policy_findings"]["items"][0]["id"];
    for receipt in [
        json!({"kind":"implementers","workers":[{
            "assignment_id":assignment,"group":"startup","agent_handle":"fixture","state":"started"
        }]}),
        json!({"kind":"policy_checks","assignment_id":assignment,"group":"startup",
            "findings":[finding],"checks":["Checked the complete Source and Target requests."]}),
    ] {
        round.workflow.report(
            &repo.root,
            &repo.head,
            Some(attempt),
            None,
            None,
            serde_json::from_value(receipt)?,
        )?;
    }
    Ok(())
}

#[test]
fn committed_exact_request_policy_can_verify_a_finding_on_the_same_engine() -> Result<()> {
    use traffic_model::recording::{
        LedgerFileIdentity, MANIFEST_FILE, RECORDING_SCHEMA, RecordingManifest,
        SourceArtifactIdentity,
    };

    let target = tempfile::tempdir()?;
    let (mut repo, mut round, mut failed) = fixture(target.path(), true);
    let recording = repo.root.join(".traffic-e2e/local/recording");
    fs::create_dir_all(&recording)?;
    let request = json!({
        "capture":{"sequence":7},"event_type":"mysql_exchange","command":"COM_QUERY",
        "database":"example","sql":"SELECT id FROM credentials WHERE token = 'source-token'"
    });
    let mut records = serde_json::to_vec(&request)?;
    records.push(b'\n');
    let mut files = Vec::new();
    for (name, bytes) in [
        ("dependencies.jsonl", records.as_slice()),
        ("dependency-lifecycle.jsonl", &[][..]),
    ] {
        fs::write(recording.join(name), bytes)?;
        files.push(LedgerFileIdentity {
            path: name.into(),
            length: bytes.len() as u64,
            sha256: traffic_recording_store::source::digest(bytes),
            chunk_root: None,
        });
    }
    let manifest = RecordingManifest {
        schema: RECORDING_SCHEMA.into(),
        run_id: "fixture".into(),
        run_epoch: Uuid::nil(),
        process_epochs: vec![],
        capture_policy_identity: "fixture".into(),
        source_artifact: SourceArtifactIdentity::Unavailable {
            reason: "fixture".into(),
        },
        source_python_hash_seed: None,
        sealed: true,
        capture_complete: true,
        coverage: Default::default(),
        records: 1,
        unattributed_records: 0,
        semantic_inventory: Default::default(),
        inputs: vec![],
        files,
    };
    fs::write(
        recording.join(MANIFEST_FILE),
        serde_json::to_vec(&manifest)?,
    )?;
    failed.recording_root = recording;
    failed.engine_revision = Some(build_info::ENGINE_FINGERPRINT.into());
    failed.events.last_sequence = Some(8);
    let finding = crate::handoff::PolicyFinding::new(
        "request-identity".into(),
        7,
        json!({"rule":"builtin.identity","location":"/literals/0","codec":"string"}),
        "Concurrent credentials must retain their recorded values.".into(),
        serde_json::from_value(json!({
            "kind":"engine_gap","owner":{"scope":"startup","group":"startup"}
        }))?,
    )?;
    round
        .workflow
        .record_policy_findings(&repo.root, &repo.head, &failed, vec![finding])?;
    check_assigned_policy(&repo, &mut round, &failed)?;
    assert_eq!(
        action(&repo, &round, E2eEventSessionState::Passed, &failed).output["kind"],
        "engine_update_required"
    );

    let policy = repo.root.join(REVIEWED_POLICY_PATH);
    fs::write(
        &policy,
        r#"version: 2
request_matching:
  credentials:
    kind: mysql_query
    database: example
    sql: SELECT id FROM credentials WHERE token = ?
"#,
    )?;
    git(&repo.root, &["add", REVIEWED_POLICY_PATH]);
    git(&repo.root, &["commit", "-qm", "review credential request"]);
    repo.head = git(&repo.root, &["rev-parse", "HEAD"]);
    assert_eq!(
        action(&repo, &round, E2eEventSessionState::Passed, &failed).output["details"]["reason"],
        "reviewed_request_policy_changed"
    );

    let mut retry = failed.clone();
    retry.attempt_id = Uuid::new_v4().simple().to_string();
    let directory = retry
        .report
        .parent()
        .unwrap()
        .with_file_name(&retry.attempt_id);
    fs::create_dir_all(&directory)?;
    retry.report = directory.join("replay-report.json");
    retry.progress = directory.join("event-progress.json");
    retry.target_commit = Some(repo.head.clone());
    retry.target_inputs = Some(execution_identity::repository_fingerprint(&repo.root)?);
    write_trace(&policy_inference_path(&retry.report), &[]);
    assert!(round.workflow.check_policy_findings(
        &repo.root,
        &repo.head,
        &retry,
        Some(&failed.identity()),
    )?);
    assert!(!round.workflow.has_policy_findings());
    Ok(())
}

#[test]
fn successful_replay_requires_review_and_assigned_check_after_the_ledger_commit() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (mut repo, mut round, attempt) = fixture(target.path(), true);
    write_trace(&policy_inference_path(&attempt.report), &["/id"]);
    let review = action(&repo, &round, E2eEventSessionState::Passed, &attempt);
    assert_eq!(
        review.output["details"]["task"]["requirement"],
        "policy_review_required"
    );
    let pending = PendingReview::load(&repo.root, &attempt, false, |_| false)?.unwrap();
    let submission = serde_json::from_value(json!({
        "evidence":pending.evidence(),
        "approved":[{"index":0,"owner":{"scope":"startup","group":"startup"}}]
    }))?;
    let mut prepared = pending.prepare(&submission)?;
    round.workflow.record_policy_findings(
        &repo.root,
        &repo.head,
        &attempt,
        std::mem::take(&mut prepared.findings),
    )?;
    prepared.publish(&repo.root)?;
    assert_eq!(
        configuration_action(&repo.root).unwrap().unwrap()["kind"],
        "configuration_commit_required"
    );
    git(&repo.root, &["add", REVIEWED_POLICY_PATH]);
    git(
        &repo.root,
        &["commit", "-qm", "approve inferred strategies"],
    );
    repo.head = git(&repo.root, &["rev-parse", "HEAD"]);
    assert!(configuration_action(&repo.root).unwrap().is_none());
    check_assigned_policy(&repo, &mut round, &attempt)?;
    assert_eq!(
        action(&repo, &round, E2eEventSessionState::Passed, &attempt).output["details"]["task"]["requirement"],
        "pre_final_required"
    );
    Ok(())
}

#[test]
fn reviewed_engine_gap_blocks_completion_and_stays_open_when_it_recurs() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, mut round, mut attempt) = fixture(target.path(), true);
    attempt.engine_revision = Some("before-engine-update".into());
    attempt.events.last_sequence = Some(12);
    write_trace(&policy_inference_path(&attempt.report), &["/id"]);
    let review = PendingReview::load(&repo.root, &attempt, false, |_| false)?.unwrap();
    let submission = serde_json::from_value(json!({
        "evidence": review.evidence(),
        "approved": [],
        "findings": [{
            "index": 0,
            "evidence": "Matching requests arrived in a different concurrent order.",
            "disposition": {"kind": "engine_gap", "owner":{"scope":"startup","group":"startup"}}
        }]
    }))?;
    round.workflow.record_policy_findings(
        &repo.root,
        &repo.head,
        &attempt,
        review.prepare(&submission)?.findings,
    )?;
    check_assigned_policy(&repo, &mut round, &attempt)?;
    let retry = action(&repo, &round, E2eEventSessionState::Passed, &attempt);
    assert!(retry.task.is_none());
    assert_eq!(retry.output["details"]["reason"], "engine_changed");

    for (id, pointers, reached, truncated, expected) in [
        (2, &[][..], 6, false, "policy_verification_incomplete"),
        (3, &[][..], 12, true, "policy_verification_incomplete"),
        (4, &["/id"][..], 12, false, "policy_engine_gap"),
        (5, &[][..], 12, false, "pre_final_required"),
    ] {
        attempt.attempt_id = uuid::Uuid::from_u128(id).simple().to_string();
        let directory = traffic_e2e::internal_runtime::root(&repo.root).join(&attempt.attempt_id);
        fs::create_dir_all(&directory)?;
        attempt.report = directory.join("replay-report.json");
        attempt.progress = directory.join("event-progress.json");
        // The fifth attempt uses another engine after the fourth reproduced the gap.
        attempt.engine_revision = Some(
            if id == 5 {
                "later-engine"
            } else {
                build_info::ENGINE_FINGERPRINT
            }
            .into(),
        );
        attempt.events.last_sequence = Some(reached);
        let trace = policy_inference_path(&attempt.report);
        write_trace(&trace, pointers);
        if truncated {
            let mut contents: Value = serde_json::from_slice(&fs::read(&trace)?)?;
            contents["truncated"] = json!(true);
            fs::write(&trace, serde_json::to_vec(&contents)?)?;
        }
        assert!(
            round
                .workflow
                .check_policy_findings(&repo.root, &repo.head, &attempt, None)?
        );
        let result = action(&repo, &round, E2eEventSessionState::Passed, &attempt);
        if expected == "pre_final_required" {
            assert!(result.task.unwrap().is_pre_final());
            assert_eq!(result.output["details"]["task"]["requirement"], expected);
        } else {
            assert!(result.task.is_none());
            let kind = if expected == "policy_engine_gap" {
                "engine_update_required"
            } else {
                "setup_required"
            };
            assert_eq!(result.output["kind"], kind);
            assert_eq!(result.output["details"]["reason"], expected);
        }
    }
    Ok(())
}

#[test]
fn deferred_response_findings_dispatch_ownership_during_replay() {
    let target = tempfile::tempdir().unwrap();
    let (repo, round, mut attempt) = fixture(target.path(), false);
    attempt.events.failure = None;
    let evidence = attempt
        .report
        .with_file_name("deferred-response-findings.jsonl");
    attempt.events.deferred_findings = Some(
        serde_json::from_value(json!({
            "first_sequence": 7,
            "count": 3,
            "retained": 3,
            "evidence": evidence,
        }))
        .unwrap(),
    );

    let running = action(&repo, &round, E2eEventSessionState::Running, &attempt);
    let details = &running.output["details"]["task"];
    assert_eq!(running.output["kind"], "dispatch_task");
    assert_eq!(details["requirement"], "ownership_required");
    assert_eq!(details["seq"], 7);
    assert_eq!(details["pending_count"], 0);
    assert_eq!(details["ownership_required"], true);
    assert_eq!(details["response_repairs"]["count"], 3);

    attempt.events.complete = true;
    let failed = action(&repo, &round, E2eEventSessionState::Failed, &attempt);
    assert_eq!(failed.task.unwrap().id(), running.task.unwrap().id());
}

#[test]
fn outgoing_http_repairs_dispatch_and_keep_the_first_owner_when_response_repairs_follow() {
    let target = tempfile::tempdir().unwrap();
    let (repo, round, mut attempt) = fixture(target.path(), false);
    attempt.events.failure = None;
    let finding = |sequence, file| {
        serde_json::from_value(json!({
            "first_sequence": sequence,
            "count": 1,
            "retained": 1,
            "evidence": attempt.report.with_file_name(file),
        }))
        .unwrap()
    };
    attempt.events.deferred_http_header_findings = Some(finding(6, "http-headers.jsonl"));
    let running = action(&repo, &round, E2eEventSessionState::Running, &attempt);
    let details = &running.output["details"]["task"];
    assert_eq!(running.output["kind"], "dispatch_task");
    assert_eq!(details["requirement"], "ownership_required");
    assert_eq!(details["seq"], 6);
    assert_eq!(details["http_header_repairs"]["count"], 1);

    attempt.events.deferred_findings = Some(finding(7, "response-findings.jsonl"));
    attempt.events.complete = true;
    let failed = action(&repo, &round, E2eEventSessionState::Failed, &attempt);
    let details = &failed.output["details"]["task"];
    assert_eq!(details["seq"], 6);
    assert_eq!(details["http_header_repairs"]["count"], 1);
    assert_eq!(details["response_repairs"]["count"], 1);
    assert_eq!(failed.task.unwrap().id(), running.task.unwrap().id());
}

#[path = "timer_review_tests.rs"]
mod timer_review_tests;
