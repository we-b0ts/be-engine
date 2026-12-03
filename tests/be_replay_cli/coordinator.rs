use super::*;

fn bare(root: &Path) -> Value {
    successful(command(root, &["status"]))
}

fn role_input(root: &Path, action: &Value) -> Value {
    let query = action["query"].as_array().unwrap();
    successful(command(
        root,
        &query
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>(),
    ))
}

#[tokio::test]
async fn detached_start_returns_one_receipt_and_publishes_failure_to_status() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    let recording = recording_dir(root);
    seal_events(&recording).await;
    fs::write(recording.join("events.tsv"), b"broken\n").unwrap();
    let output = command(
        root,
        &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
    );
    assert!(output.stderr.is_empty());
    let receipt = successful(output);
    assert_eq!(receipt["accepted"], true);
    assert!(receipt["attempt_id"].is_string());
    assert_eq!(receipt["next"]["command"], json!(["status"]));
    assert!(receipt.get("session").is_none());
    let mut status = bare(root);
    assert_eq!(status["session"]["attempt_id"], receipt["attempt_id"]);
    if status["action"].is_null() {
        status = successful(command(
            root,
            &[
                "status",
                "--after",
                status["action_cursor"].as_str().unwrap(),
                "--wait",
                "10s",
            ],
        ));
    }
    assert_eq!(status["state"], "failed");
    assert_eq!(status["action"]["kind"], "setup_required");
}

#[tokio::test]
async fn timer_review_dispatch_receipts_and_early_delivery_are_independent() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    fs::write(
        root.join(".traffic-e2e/apis.yaml"),
        "one: [/one]\ntwo: [/two]\n",
    )
    .unwrap();
    commit_catalog(root);
    seal_events_with_apis(
        &recording_dir(root),
        &[(800, "GET", "/one"), (900, "GET", "/two")],
    )
    .await;
    let failed = run_attempt_with_invalid_source(
        root,
        &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
    );
    publish_mismatch(failed.clone(), 5);
    let frozen =
        Path::new(failed["report"].as_str().unwrap()).with_file_name("replay-timer-plan.json");
    fs::create_dir_all(frozen.parent().unwrap()).unwrap();
    fs::write(frozen, "{}").unwrap();

    let analyst = bare(root);
    let action = &analyst["action"];
    assert_eq!(action["task_type"], "timer-review");
    assert!(action.get("details").is_none());
    let input = role_input(root, action);
    assert_eq!(input["task"]["timer_review"]["new_decisions"], 0);
    let mut registration = action["next"]["receipt"].clone();
    registration["agent_handle"] = json!("analyst");
    let next = successful(report(root, registration.clone()));
    assert_eq!(next["action"]["role"], "api-implementer");
    assert_ne!(next["action_cursor"], analyst["action_cursor"]);
    assert_eq!(bare(root)["action_cursor"], next["action_cursor"]);
    assert_eq!(
        successful(report(root, registration.clone()))["action_cursor"],
        next["action_cursor"]
    );
    registration["agent_handle"] = json!("other");
    assert!(!report(root, registration).status.success());
    let worker = role_input(root, &next["action"]);
    assert_eq!(worker["task"]["assignment_id"], next["action"]["task_id"]);
    let mut started = next["action"]["next"]["receipt"].clone();
    started["workers"][0]["agent_handle"] = json!("first-worker");
    let second = successful(report(root, started));
    assert_eq!(second["action"]["role"], "api-implementer");
    assert_ne!(second["action"]["task_id"], next["action"]["task_id"]);

    // A registered analyst's delivery can interrupt dispatch of the next worker.
    let path = root.join("findings.json");
    let mut observed = json!({"kind":"task_status","state":"delivered","artifact":path,
        "task_id":action["task_id"],"agent_handle":"wrong"});
    assert!(!report(root, observed.clone()).status.success());
    observed["agent_handle"] = json!("analyst");
    let delivery = successful(report(root, observed));
    assert_eq!(
        delivery["action"]["command"],
        json!(["plan", "--findings", path])
    );
    let artifact = json!({"task_id":action["task_id"],"agent_handle":"analyst","timer_review":{
        "recording_id":RECORDING_ID,"evidence":input["task"]["timer_review"]["evidence"],
        "assessment":"No Source wait is missing in this fixture","disposition":{"kind":"approved"}}});
    let resumed = successful(plan(root, artifact));
    assert_ne!(resumed["action"]["kind"], "submit_delivery");
}

#[tokio::test]
async fn idle_watch_wakes_for_a_registered_analysts_delivery() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    seal_events_with_apis(&recording_dir(root), &[(800, "GET", "/new")]).await;
    let analyst = confirm_recording(root);
    let pending = register_task(root, &analyst, "watch-analyst");
    let cursor = pending["action_cursor"].as_str().unwrap();
    assert!(pending["action"].is_null());
    let timeout = successful(command(
        root,
        &["status", "--after", cursor, "--wait", "0s"],
    ));
    assert_eq!(timeout["action_cursor"], cursor);
    assert_eq!(timeout["timed_out"], true);
    let child = Command::new(env!("CARGO_BIN_EXE_be-replay"))
        .arg("--target-root")
        .arg(root)
        .args(["status", "--after", cursor, "--wait", "10s"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    successful(report(
        root,
        json!({"kind":"task_status","task_id":analyst["action"]["task_id"],
        "agent_handle":"watch-analyst","state":"delivered","artifact":"/tmp/returned-findings.json"}),
    ));
    let changed = successful(child.wait_with_output().unwrap());
    assert_eq!(changed["action"]["kind"], "submit_delivery");
    assert_ne!(changed["action_cursor"], cursor);
}

#[tokio::test]
async fn supplemental_ownership_reopens_a_finished_group_and_disputes_reopen_only_linked_events() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    fs::write(
        root.join(".traffic-e2e/apis.yaml"),
        "one: [/one]\ntwo: [/two]\n",
    )
    .unwrap();
    commit_catalog(root);
    let recording = recording_dir(root);
    seal_events_for_window(
        &recording,
        &[(800, "GET", "/one"), (900, "GET", "/two")],
        &[1000, 1100],
    )
    .await;
    let failed = run_attempt_with_invalid_source(
        root,
        &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
    );
    publish_mismatch(failed.clone(), 2);
    register_implementers(root);
    let assigned = assignments(root);
    let old = group(&assigned, "one");
    successful(report(root, window_confirmation(old, &[8])));
    let ownership = json!({"kind":"sequence_ownership","group":"one","assignment_id":old["assignment_id"],
        "request_seq":8,"scope":"api:/one","sequences":[10,12],"evidence":"Matched Source call sites"});
    let mut unknown = ownership.clone();
    unknown["assignment_id"] = json!(uuid::Uuid::new_v4());
    assert!(!report(root, unknown).status.success());
    let supplemented = successful(report(root, ownership.clone()));
    let fresh = group(&supplemented, "one");
    assert_ne!(old["assignment_id"], fresh["assignment_id"]);
    assert_eq!(fresh["items"][0]["sequences"], json!([10, 11, 12, 13]));
    successful(report(root, ownership.clone()));
    assert!(
        !report(root, window_confirmation(old, &[10]))
            .status
            .success()
    );
    register_implementers(root);
    successful(report(root, window_confirmation(fresh, &[10, 11, 12, 13])));
    let dispute = json!({"kind":"ownership_dispute","group":"one","assignment_id":fresh["assignment_id"],
        "attempt_id":failed["attempt_id"],"sequences":[10],"evidence":"Source trace links query 10 to /two"});
    let mut wrong = dispute.clone();
    wrong["sequences"] = json!([10, 9]);
    assert!(!report(root, wrong).status.success());
    let reopened = successful(report(root, dispute.clone()));
    assert_eq!(reopened["action"]["task_type"], "lookahead-ownership");
    assert_eq!(
        role_input(root, &reopened["action"])["task"]["ownership_disputes"][0]["sequences"],
        json!([10])
    );
    assert_eq!(
        successful(report(root, dispute))["action"],
        reopened["action"]
    );
    assert!(!report(root, ownership).status.success());
    let analyst = register_task(root, &reopened, "correcting-analyst");
    fs::write(recording.join("corrected.seq"), "10\n").unwrap();
    let updated = successful(plan(
        root,
        bind_delivery(
            json!({"lookahead":[{"scope":"api:/two","group":"two",
        "sequences_file":"corrected.seq","evidence":"Source query belongs to request 9"}]}),
            &analyst,
        ),
    ));
    let recipient = group(&updated, "two");
    assert_eq!(recipient["items"][0]["sequences"], json!([9, 10, 11]));
    assert_eq!(
        recipient["assignment_id"],
        group(&assigned, "two")["assignment_id"]
    );
    assert_eq!(updated["action"]["kind"], "notify_agent");
    successful(report(root, updated["action"]["next"]["receipt"].clone()));
    assert!(
        !report(root, window_confirmation(fresh, &[10, 11]))
            .status
            .success()
    );
    successful(report(root, window_confirmation(recipient, &[10, 11])));
}
