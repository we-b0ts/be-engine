use super::*;

fn bare(root: &Path) -> Value {
    successful(command(root, &["status"]))
}

fn keep_checkpoint_without_workflow(round: &Path, mut checkpoint: Value) {
    use std::os::unix::fs::MetadataExt;

    fs::write(round, br#"{"workflow":false}"#).unwrap();
    let metadata = fs::metadata(round).unwrap();
    checkpoint["snapshot"] = json!({
        "device":metadata.dev(), "inode":metadata.ino(), "length":metadata.len(),
        "modified":[metadata.mtime(),metadata.mtime_nsec()],
        "changed":[metadata.ctime(),metadata.ctime_nsec()]
    });
    fs::write(
        round.with_extension("actions"),
        serde_json::to_vec(&checkpoint).unwrap(),
    )
    .unwrap();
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
async fn status_reuses_an_observed_target_code_retry_until_its_inputs_change() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    seal_events(&recording_dir(root)).await;
    let mut failed = run_attempt_with_invalid_source(
        root,
        &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
    );
    failed["target_inputs"] =
        json!(traffic_e2e::execution_identity::repository_fingerprint(root).unwrap());
    publish_mismatch(failed, 5);

    let analyst = register_task(root, &bare(root), "fixture-analyst");
    successful(plan(
        root,
        bind_delivery(
            json!({"ownership":{"seq":5,"scope":"startup","group":"startup"}}),
            &analyst,
        ),
    ));
    let active = register_implementers(root);
    let worker = group(&active, "startup");
    successful(report(root, window_confirmation(worker, &[7])));
    successful(report(
        root,
        json!({
            "kind":"engine_gap","group":"startup","assignment_id":worker["assignment_id"],
            "sequences":[5],"evidence":"The run consumed the dependency on the wrong connection."
        }),
    ));

    let code = root.join("target.rs");
    fs::write(&code, "fn repaired() {}\n").unwrap();
    git(root, &["add", "target.rs"]);
    git(root, &["commit", "-qm", "repair Target"]);
    let first = bare(root);
    assert_eq!(first["state"], "failed");
    assert_eq!(first["action"]["kind"], "advance_required");
    assert_eq!(first["action"]["details"]["reason"], "target_code_changed");
    assert_eq!(bare(root), first);

    fs::write(&code, "fn uncommitted() {}\n").unwrap();
    let dirty = bare(root);
    assert_ne!(dirty["action"]["details"]["reason"], "target_code_changed");
    let events = recording_dir(root).join("events.tsv");
    let sealed = fs::read(&events).unwrap();
    fs::write(&events, b"invalid Source fixture\n").unwrap();
    let blocked_run = command(root, &["run", "--wait"]);
    fs::write(events, sealed).unwrap();
    assert!(!blocked_run.status.success());
    assert_eq!(bare(root)["session"], first["session"]);
    git(root, &["restore", "--", "target.rs"]);

    git(root, &["update-index", "--force-remove", "target.rs"]);
    assert_eq!(fs::read_to_string(&code).unwrap(), "fn repaired() {}\n");
    assert_ne!(
        bare(root)["action"]["details"]["reason"],
        "target_code_changed"
    );
    git(root, &["add", "target.rs"]);
    let restored = bare(root);
    assert_eq!(restored["action"], first["action"]);
    assert_ne!(restored["action_cursor"], first["action_cursor"]);

    let round = active_round_file(root);
    let actions = round.with_extension("actions");
    let mut legacy: Value = serde_json::from_slice(&fs::read(&actions).unwrap()).unwrap();
    assert!(legacy["target_retry"]["inputs"].is_object());
    legacy["target_retry"]
        .as_object_mut()
        .unwrap()
        .remove("inputs");
    fs::write(&actions, serde_json::to_vec(&legacy).unwrap()).unwrap();
    assert_eq!(bare(root), restored);

    let checkpoint: Value = serde_json::from_slice(&fs::read(&actions).unwrap()).unwrap();
    assert_eq!(
        checkpoint["target_retry"]["attempt_id"],
        restored["session"]["attempt_id"]
    );
    // A valid stamp paired with a deliberately undecodable workflow proves
    // that the compact query never opens or decodes the round snapshot.
    keep_checkpoint_without_workflow(&round, checkpoint);
    assert_eq!(bare(root), restored);
    assert!(
        !command(root, &["status", "--with-assignments"])
            .status
            .success()
    );

    let dispatch_plan = root.join(".traffic-e2e/local/session-dispatch.json");
    fs::write(&dispatch_plan, b"{}").unwrap();
    assert!(!command(root, &["status"]).status.success());
    fs::remove_file(dispatch_plan).unwrap();
    assert_eq!(bare(root), restored);

    let timer_plan = root.join(format!(".traffic-e2e/local/timer-plan-{RECORDING_ID}.json"));
    fs::write(timer_plan, b"{}").unwrap();
    assert!(!command(root, &["status"]).status.success());
}

#[tokio::test]
async fn settled_failure_dispatches_workers_without_reopening_the_window() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    fs::write(root.join(".traffic-e2e/apis.yaml"), "one: [/one]\n").unwrap();
    commit_catalog(root);
    seal_events_with_apis(&recording_dir(root), &[(800, "GET", "/one")]).await;
    let failed = run_attempt_with_invalid_source(
        root,
        &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
    );
    publish_mismatch_with_deferred(&failed, 5, &[8]);
    let replay_report = Path::new(failed["report"].as_str().unwrap());
    fs::write(replay_report.with_file_name("replay-timer-plan.json"), "{}").unwrap();
    let worker = bare(root);
    let action = &worker["action"];
    assert_eq!(action["kind"], "dispatch_agent");
    assert_eq!(action["role"], "api-implementer");
    assert_eq!(action["group"], "one");
    assert_eq!(
        action["next"]["receipt"]["action_cursor"],
        worker["action_cursor"]
    );

    let round = active_round_file(root);
    let actions = round.with_extension("actions");
    let checkpoint: Value = serde_json::from_slice(&fs::read(&actions).unwrap()).unwrap();
    assert!(checkpoint["settled_work"].is_object());
    keep_checkpoint_without_workflow(&round, checkpoint);
    assert_eq!(bare(root), worker);
    assert!(
        !command(root, &["status", "--with-assignments"])
            .status
            .success()
    );

    let journal = replay_report.with_file_name("replay-report-inferred-timers.jsonl");
    fs::write(&journal, b"").unwrap();
    assert!(!command(root, &["status"]).status.success());
    fs::remove_file(journal).unwrap();
    assert_eq!(bare(root), worker);

    let configured = root.join(format!(".traffic-e2e/local/timer-plan-{RECORDING_ID}.json"));
    fs::write(&configured, b"{}").unwrap();
    assert!(!command(root, &["status"]).status.success());
    fs::remove_file(configured).unwrap();
    assert_eq!(bare(root), worker);

    let progress = Path::new(failed["progress"].as_str().unwrap());
    let attempt_scope = progress.parent().unwrap().parent().unwrap();
    let current = attempt_scope.join("current-attempt.json");
    let prior_pointer = fs::read(&current).unwrap();
    let next_id = uuid::Uuid::new_v4().simple().to_string();
    let next_dir = attempt_scope.join(&next_id);
    fs::create_dir(&next_dir).unwrap();
    fs::File::create(next_dir.join("attempt.lock")).unwrap();
    let mut next = failed.clone();
    next["attempt_id"] = json!(next_id);
    next["progress"] = json!(next_dir.join("event-progress.json"));
    next["report"] = json!(next_dir.join("replay-report.json"));
    publish_mismatch(next, 5);
    fs::write(&current, json!({"id":next_id}).to_string()).unwrap();
    assert!(!command(root, &["status"]).status.success());
    fs::write(current, prior_pointer).unwrap();
    assert_eq!(bare(root), worker);

    let mut changed: Value = serde_json::from_slice(&fs::read(&actions).unwrap()).unwrap();
    changed["settled_work"]["engine_revision"] = json!("replaced-engine");
    fs::write(actions, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(!command(root, &["status"]).status.success());
}

#[tokio::test]
async fn timer_diagnosis_can_run_alongside_case_implementers() {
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
    publish_mismatch_with_wakes(
        failed.clone(),
        5,
        &[
            json!({"site":"poll","stream":"main","occurrence":1,"wake_seq":5,"wake_offset_micros":400}),
        ],
    );
    add_deferred(&failed, &[8]);
    let frozen =
        Path::new(failed["report"].as_str().unwrap()).with_file_name("replay-timer-plan.json");
    fs::create_dir_all(frozen.parent().unwrap()).unwrap();
    fs::write(frozen, r#"{"learned":[{"site":"poll","stream":"main","occurrence":1,"wake_at":5,"consumed_through":0}]}"#).unwrap();

    assert_eq!(bare(root)["action"]["role"], "api-implementer");
    register_implementers(root);
    let analyst = bare(root);
    let action = &analyst["action"];
    assert_eq!(action["task_type"], "timer-review");
    assert_eq!(assignments(root)["handoff"]["window"]["from_seq"], 5);
    let input = role_input(root, action);
    assert_eq!(input["task"]["timer_review"]["related_decisions"], 1);
    let mut registration = action["next"]["receipt"].clone();
    registration["agent_handle"] = json!("analyst");
    let next = successful(report(root, registration.clone()));
    assert_eq!(
        next["handoff"]["workflow_action"]["details"]["task"]["agent_handle"],
        "analyst"
    );
    assert_eq!(
        successful(report(root, registration.clone()))["action_cursor"],
        next["action_cursor"]
    );
    registration["agent_handle"] = json!("other");
    assert!(!report(root, registration).status.success());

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

    let artifact = json!({"task_id":action["task_id"],"agent_handle":"analyst",
        "ownership":{"seq":5,"scope":"startup","group":"startup"},"timer_review":{
        "recording_id":RECORDING_ID,"evidence":input["task"]["timer_review"]["evidence"],
        "assessment":"The recorded wake matches the Target polling order.",
        "disposition":{"kind":"approved"}}});
    successful(plan(root, artifact));
    let batch = assignments(root);
    assert_eq!(batch["handoff"]["window"]["from_seq"], 5);
    assert_eq!(batch["action"]["role"], "api-implementer");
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

    let actions = active_round_file(root).with_extension("actions");
    let mut checkpoint: Value = serde_json::from_slice(&fs::read(&actions).unwrap()).unwrap();
    assert!(checkpoint["settled_work"].is_object());
    let task_id = analyst["action"]["task_id"].as_str().unwrap();
    checkpoint["coordinator"]["observations"][task_id]["checked"] = json!("2000-01-01T00:00:00Z");
    fs::write(actions, serde_json::to_vec(&checkpoint).unwrap()).unwrap();
    let check = bare(root);
    assert_eq!(check["action"]["kind"], "check_agent");
    let cursor = check["action_cursor"].as_str().unwrap();
    let mut delivery = check["action"]["next"]["receipt"].clone();
    assert_eq!(delivery["action_cursor"], cursor);
    delivery["state"] = json!("delivered");
    delivery["artifact"] = json!("/tmp/returned-findings.json");

    let child = Command::new(env!("CARGO_BIN_EXE_be-replay"))
        .arg("--target-root")
        .arg(root)
        .args(["status", "--after", cursor, "--wait", "10s"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    successful(report(root, delivery));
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
    publish_mismatch_with_deferred(&failed, 2, &[8, 9, 10, 12]);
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
    successful(report(root, window_confirmation(fresh, &[12, 13])));
    successful(report(
        root,
        json!({"kind":"engine_gap","group":"one","assignment_id":fresh["assignment_id"],
        "sequences":[10,11],"evidence":"The initially assigned group could not find the call"}),
    ));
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

#[tokio::test]
async fn an_older_lookahead_gap_is_verified_after_integrating_the_frontier_fix() {
    use std::os::unix::fs::MetadataExt;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    fs::write(root.join(".traffic-e2e/apis.yaml"), "later: [/later]\n").unwrap();
    commit_catalog(root);
    seal_events_with_apis(&recording_dir(root), &[(800, "GET", "/later")]).await;
    let failed = run_attempt_with_invalid_source(
        root,
        &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
    );
    publish_mismatch_with_wakes(
        failed.clone(),
        5,
        &[
            json!({"site":"startup","stream":"main","occurrence":1,"wake_seq":5,"wake_offset_micros":400}),
        ],
    );
    add_deferred(&failed, &[8]);
    let frozen =
        Path::new(failed["report"].as_str().unwrap()).with_file_name("replay-timer-plan.json");
    fs::create_dir_all(frozen.parent().unwrap()).unwrap();
    fs::write(frozen, "{}").unwrap();
    register_implementers(root);
    let review = assignments(root);
    let timer = &review["handoff"]["workflow_action"]["details"]["task"]["timer_review"];
    let analyst = register_task(root, &review, "fixture-analyst");
    successful(plan(
        root,
        bind_delivery(
            json!({"ownership":{"seq":5,"scope":"startup","group":"startup"},
                "timer_review":{"recording_id":RECORDING_ID,"evidence":timer["evidence"],
                    "assessment":"The startup timer delays the recorded request.",
                    "disposition":{"kind":"target_defect","group":"startup","scope":"startup"}}}),
            &analyst,
        ),
    ));
    let active = register_implementers(root);
    let later = group(&active, "later");
    let startup = group(&active, "startup");
    successful(report(
        root,
        json!({"kind":"engine_gap","group":"later","assignment_id":later["assignment_id"],
        "sequences":[8],"evidence":"A standalone later event requires an engine correction"}),
    ));
    let branch = git(root, &["branch", "--show-current"]);
    let fix = fixture_fix(root, "worker-fix", "startup.rs", &branch);
    successful(report(root, window_confirmation(startup, &[7])));

    let receipt_file = recording_dir(root).join("frontier-fix.json");
    let finding = &active["handoff"]["policy_findings"]["items"][0]["id"];
    let mut delivery = delivery(startup, &fix, 5);
    delivery["fixes"][0]["policy_findings"] = json!([finding]);
    fs::write(&receipt_file, delivery.to_string()).unwrap();
    let reported = successful(command(
        root,
        &["report", "--file", receipt_file.to_str().unwrap()],
    ));
    assert_eq!(reported["next"]["command"], json!(["status"]));
    let snapshot = active_round_file(root);
    let round_inode = fs::metadata(&snapshot).unwrap().ino();
    let dispatched = assignments(root);
    assert_dispatch(&dispatched, "integration_required", "code-integrator");
    assert_eq!(dispatched["handoff"]["window"]["pending_confirmations"], 1);
    assert_eq!(round_inode, fs::metadata(&snapshot).unwrap().ino());
    let actions = snapshot.with_extension("actions");
    let actions_inode = fs::metadata(&actions).unwrap().ino();
    assert_eq!(bare(root)["action_cursor"], dispatched["action_cursor"]);
    assert_eq!(actions_inode, fs::metadata(&actions).unwrap().ino());

    let integrator = register_task(root, &dispatched, "fixture-integrator");
    git(root, &["merge", "--ff-only", &fix]);
    let ready = successful(report(
        root,
        bind_delivery(
            json!({"kind":"candidate","attempt_id":failed["attempt_id"],"commit":fix,"included_fixes":[fix]}),
            &integrator,
        ),
    ));
    assert_eq!(ready["action"]["command"], json!(["run"]));
    assert_eq!(ready["action"]["details"]["candidate_commit"], fix);
    assert_eq!(ready["handoff"]["window"]["pending_confirmations"], 1);
    let retry = run_attempt_with_invalid_source(root, &["run"]);
    assert_eq!(retry["target_commit"], fix);
    assert_eq!(retry["engine_revision"], failed["engine_revision"]);
    check_build_recovery(root, &fix, retry);
}

fn check_build_recovery(root: &Path, candidate: &str, mut build: Value) {
    build["phase"] = json!("building");
    build["error"] = json!("target image build failed");
    persist_attempt(&build);
    let setup = bare(root);
    assert_eq!(setup["action"]["details"]["reason"], "target_build_failed");
    assert_eq!(setup["action"]["role"], "code-integrator");
    assert!(setup["action"].get("command_after_resolution").is_none());
    assert!(!command(root, &["run"]).status.success());

    fs::write(root.join("Cargo.lock"), "version = 4\n").unwrap();
    git(root, &["add", "Cargo.lock"]);
    git(root, &["commit", "-qm", "refresh Target lockfile"]);
    let ready = assignments(root);
    assert_eq!(ready["state"], "failed");
    assert_eq!(ready["phase"], "building");
    assert_eq!(ready["session"]["attempt_id"], build["attempt_id"]);
    assert_eq!(ready["action"]["command"], json!(["run"]));
    assert_eq!(ready["action"]["details"]["candidate_commit"], candidate);
    assert_eq!(
        ready["action"]["details"]["target_commit"],
        git(root, &["rev-parse", "HEAD"])
    );
    assert_ne!(ready["action_cursor"], setup["action_cursor"]);
    assert_eq!(ready["handoff"]["window"]["pending_confirmations"], 1);
    assert_eq!(
        ready["handoff"]["policy_findings"]["items"][0]["candidate"],
        candidate
    );
    assert!(
        !report(root, setup["action"]["next"]["receipt"].clone())
            .status
            .success()
    );

    // A legacy batch with an uncovered seq must still supply its actual receipt.
    let path = active_round_file(root);
    let saved = fs::read(&path).unwrap();
    let mut snapshot: Value = serde_json::from_slice(&saved).unwrap();
    snapshot["workflow"]["groups"]["gaps"] = json!([]);
    fs::write(&path, snapshot.to_string()).unwrap();
    assert_ne!(bare(root)["action"]["kind"], "advance_required");
    assert_eq!(
        serde_json::from_slice::<Value>(&command(root, &["run"]).stdout).unwrap()["accepted"],
        false
    );
    assert_eq!(bare(root)["session"]["attempt_id"], build["attempt_id"]);
    fs::write(&path, saved).unwrap();

    fs::write(root.join("unrelated.rs"), "fn unrelated() {}").unwrap();
    git(root, &["add", "unrelated.rs"]);
    git(root, &["commit", "-qm", "unrelated change"]);
    assert_eq!(bare(root)["action"]["kind"], "restore_candidate");
    assert!(!command(root, &["run"]).status.success());
    git(root, &["revert", "--no-edit", "HEAD"]);
    let mut retry = run_attempt_with_invalid_source(root, &["run"]);
    assert_ne!(retry["attempt_id"], build["attempt_id"]);
    assert_eq!(retry["target_commit"], git(root, &["rev-parse", "HEAD"]));

    // A second build failure retains the same business handoff and accepts an
    // environment repair on the exact commit without admitting another edit.
    retry["phase"] = json!("building");
    persist_attempt(&retry);
    let again = bare(root);
    let receipt = again["action"]["next"]["receipt"].clone();
    assert_eq!(receipt["attempt_id"], retry["attempt_id"]);
    let resolved = successful(report(root, receipt));
    assert_eq!(resolved["action"]["details"]["candidate_commit"], candidate);
    let replayed = run_attempt_with_invalid_source(root, &["run"]);
    run_as_passed(replayed, 1);
    let passed = assignments(root);
    assert_eq!(passed["state"], "pre_final");
    assert!(passed["handoff"]["policy_findings"].is_null());
}

#[tokio::test]
async fn setup_recovery_keeps_the_diagnostic_retry_bound_to_its_frozen_plan() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    let recording = recording_dir(root);
    seal_events(&recording).await;
    let mut failed = run_attempt_with_invalid_source(
        root,
        &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
    );
    failed["target_inputs"] =
        json!(traffic_e2e::execution_identity::repository_fingerprint(root).unwrap());
    failed["target_image_id"] = json!("fixture-image");
    publish_mismatch(failed.clone(), 5);
    let analyst = register_task(root, &bare(root), "fixture-analyst");
    successful(plan(
        root,
        bind_delivery(
            json!({"ownership":{"seq":5,"scope":"startup","group":"startup"}}),
            &analyst,
        ),
    ));
    let workers = register_implementers(root);
    let startup = group(&workers, "startup");
    successful(report(root, window_confirmation(startup, &[7])));

    let witness_id = uuid::Uuid::new_v4().simple().to_string();
    let report_path = Path::new(failed["report"].as_str().unwrap());
    let attempts = Path::new(failed["progress"].as_str().unwrap())
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let diagnostic_dir = traffic_e2e::internal_runtime::root(root)
        .join("diagnostic/event-sessions")
        .join(attempts.file_name().unwrap())
        .join(&witness_id);
    let diagnostic_report = diagnostic_dir.join(report_path.file_name().unwrap());
    fs::create_dir_all(&diagnostic_dir).unwrap();
    fs::write(diagnostic_dir.join("attempt.lock"), "").unwrap();
    fs::write(&diagnostic_report, "{}").unwrap();
    let mut witness = failed.clone();
    witness["run_key"] = json!("diagnostic");
    witness["attempt_id"] = json!(witness_id);
    witness["report"] = json!(diagnostic_report);
    witness["progress"] = json!(diagnostic_dir.join("event-progress.json"));
    run_as_passed(witness, 0);
    let frozen = diagnostic_report.with_file_name("replay-timer-plan.json");
    fs::write(&frozen, "{}").unwrap();
    successful(report(
        root,
        json!({
            "kind":"replay_retry","attempt_id":failed["attempt_id"],
            "diagnostic_attempt_id":witness_id,"diagnostic_run_key":"diagnostic",
            "group":"startup","assignment_id":startup["assignment_id"],
            "checks":["Diagnostic crossed the failed request."]
        }),
    ));

    let advance = bare(root);
    assert_eq!(
        advance["action"]["details"]["reason"],
        "diagnostic_prefix_verified"
    );
    let setup_failure = run_attempt_with_invalid_source(root, &["run"]);
    let setup = bare(root);
    assert_eq!(setup["action"]["kind"], "setup_required");
    assert_eq!(setup["session"]["attempt_id"], setup_failure["attempt_id"]);
    assert!(!command(root, &["run"]).status.success());
    successful(report(root, setup["action"]["next"]["receipt"].clone()));
    assert_eq!(bare(root)["action"], advance["action"]);

    fs::write(frozen, "{\"inferred\":[]}").unwrap();
    let output = command(root, &["run", "--wait"]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("diagnostic Replay timer plan changed after the retry receipt was accepted")
    );
    assert_eq!(
        bare(root)["session"]["attempt_id"],
        setup_failure["attempt_id"]
    );
}

#[tokio::test]
async fn case_dispatch_routes_deferred_findings_and_expands_the_case_on_demand() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    fs::write(
        root.join(".traffic-e2e/apis.yaml"),
        "one: [/one]\ntwo: [/two]\n",
    )
    .unwrap();
    commit_catalog(root);
    seal_event_fixture(
        &recording_dir(root),
        &[
            (800, "GET", "/one"),
            (900, "GET", "/two"),
            (1000, "GET", "/two"),
        ],
        &[],
        true,
    )
    .await;
    let attempt = run_attempt_with_invalid_source(
        root,
        &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
    );
    publish_mismatch(attempt.clone(), 8);
    let terminal =
        Path::new(attempt["progress"].as_str().unwrap()).with_file_name("event-result.json");
    let mut failure: Value = serde_json::from_slice(&fs::read(&terminal).unwrap()).unwrap();
    failure["events"]["failure"]["planned_timer_wakes"] = json!([{"planned_seq":7,"wake_seq":8,"stream":"main","site":"wait","occurrence":1,"wake_offset_micros":4}]);
    failure["events"]["failure"]["request_context"] = json!({
        "total":3,"same_endpoint":2,"arrivals":[
            {"target_observation_id":uuid::Uuid::from_u128(11),"owner":"different_scope"},
            {"target_observation_id":uuid::Uuid::from_u128(12),"owner":"missing_metadata"},
            {"target_observation_id":uuid::Uuid::from_u128(13),"owner":"compatible",
             "comparison":{"differences":1,"positions":[{"slot":"argument","index":0}]},
             "byte_changes":{"positions":[{"slot":"argument","index":0},{"slot":"argument","index":1}]}}
        ]
    });
    let evidence = terminal.with_file_name("deferred-response-findings.jsonl");
    fs::write(&evidence, "{\"sequence\":13,\"kind\":\"response_optional\",\"pointer\":\"/optional\",\"source\":\"null\",\"target\":\"missing\"}\n").unwrap();
    failure["events"]["deferred_findings"] = json!({
        "first_sequence": 13, "count": 1, "retained": 1, "bytes": fs::metadata(&evidence).unwrap().len(), "evidence": evidence
    });
    persist_attempt(&failure);

    let status = bare(root);
    assert_eq!(status["session"]["attempts"], 1);
    assert_eq!(status["failure"]["seq"], 8);
    assert_eq!(
        status["failure"]["queries"]["case"],
        json!([
            "sequences",
            "--case-request-seq",
            "8",
            "--recording-run-id",
            RECORDING_ID
        ])
    );
    assert_eq!(status["case_review"]["owner"]["group"], "one");
    assert_eq!(status["case_review"]["phase"], "findings");
    assert_eq!(
        status["failure"]["request_context"]["arrivals"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let task = successful(command(
        root,
        &["task", status["action"]["task_id"].as_str().unwrap()],
    ));
    assert!(status["failure"].get("planned_timer_wakes").is_none());
    assert_eq!(task["failure"]["planned_timer_wakes"][0]["wake_seq"], 8);
    let row = &task["failure"]["request_context"]["arrivals"][2];
    assert_eq!(row["comparison"]["differences"], 1);
    assert_eq!(row["byte_changes"]["positions"][1]["index"], 1);
    assert_eq!(
        task["failure"]["request_context"]["arrivals"][2]["owner"],
        "compatible"
    );
    assert_eq!(
        task["failure"]["queries"]["other_targets"][1][3],
        json!(uuid::Uuid::from_u128(12))
    );
    assert_eq!(task["response_repairs"]["first_sequence"], 13);
    let scoped = |task: &Value| {
        let args = task["task"]["guide"]["findings"].as_array().unwrap();
        successful(command(
            root,
            &args.iter().map(|a| a.as_str().unwrap()).collect::<Vec<_>>(),
        ))
    };
    // The first group owns the blocker, but the response repair is for group two.
    assert_eq!(scoped(&task)["rows"], json!([]));
    assert_eq!(status["action"]["role"], "api-implementer");
    assert_eq!(status["action"]["group"], "one");
    let path = active_round_file(root);
    let checkpoint: Value =
        serde_json::from_slice(&fs::read(path.with_extension("actions")).unwrap()).unwrap();
    assert!(checkpoint["settled_work"].is_object());
    let mut registered = status["action"]["next"]["receipt"].clone();
    registered["workers"][0]["agent_handle"] = json!("agent-one");
    successful(report(root, registered));
    let next = bare(root);
    assert_eq!(next["action"]["kind"], "dispatch_agent");
    assert_eq!(next["action"]["group"], "two");
    let second = role_input(root, &next["action"]);
    let page = scoped(&second);
    assert_eq!(page["rows"][0]["sequence"], 13);
    assert_eq!(page["rows"][0]["pointer"], "/optional");

    let _ = command(root, &["run", "--wait"]);
    assert_eq!(bare(root)["session"]["attempts"], 1);
    let same_engine = command(root, &["run", "--wait", "--retry-engine"]);
    assert!(!same_engine.status.success());

    let saved: Value = serde_json::from_slice(&fs::read(active_round_file(root)).unwrap()).unwrap();
    let index = &saved["workflow"]["window"]["case_index"];
    let cases: Value =
        serde_json::from_slice(&fs::read(index["path"].as_str().unwrap()).unwrap()).unwrap();
    let case_anchors: Vec<_> = cases
        .as_array()
        .unwrap()
        .iter()
        .map(|case| case["request_seq"].as_u64().unwrap())
        .collect();
    assert_eq!(case_anchors, [8, 10]);
    assert_eq!(cases[1]["findings"], json!([13]));
    assert!(cases[2].get("sequences").is_none());
    assert_eq!(
        saved["workflow"]["window"]["coverage"]["required"],
        json!([8, 10, 13])
    );
    assert!(
        saved["workflow"]["window"]["coverage"]
            .get("unconfirmed")
            .is_none()
    );

    let found = command(
        root,
        &["sequences", "--case-pattern", "/two", "--after-seq", "9"],
    );
    assert!(found.status.success(), "{:?}", found);
    assert_eq!(String::from_utf8(found.stdout).unwrap(), "10\n11\n12\n13\n");

    allow_engine_retry(root, &mut failure);
    persist_attempt(&failure);
    let upgraded = bare(root);
    assert_eq!(upgraded["action"]["command"], json!(["run"]));
    assert_eq!(upgraded["action"]["details"]["reason"], "engine_changed");
    assert_eq!(upgraded["action"]["details"]["pending_case_deliveries"], 3);

    let retry = run_attempt_with_invalid_source(root, &["run"]);
    publish_mismatch(retry, 9);
    let stopped = bare(root);
    assert_eq!(stopped["session"]["attempts"], 2);
    assert_ne!(stopped["action"]["command"], json!(["run"]));
    let saved: Value = serde_json::from_slice(&fs::read(active_round_file(root)).unwrap()).unwrap();
    assert_eq!(
        saved["workflow"]["window"]["coverage"]["required"],
        json!([8, 9, 10, 13])
    );
}
