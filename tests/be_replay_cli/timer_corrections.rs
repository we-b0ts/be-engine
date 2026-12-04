use super::*;

#[tokio::test]
async fn analyst_submits_recording_local_corrections_and_can_replay_without_a_git_commit() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    seal_events(&recording_dir(root)).await;
    let attempt = run_attempt_with_invalid_source(
        root,
        &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
    );
    publish_mismatch(attempt.clone(), 5);
    let report_path = Path::new(attempt["report"].as_str().unwrap());
    fs::create_dir_all(report_path.parent().unwrap()).unwrap();
    let observed =
        json!({"site":"poll","stream":"main","occurrence":1,"consumed_through":0,"wake_at":3});
    let inferred = json!({
        "site":"reconnect","stream":"main","occurrence":1,"consumed_through":0,"wake_at":5,
        "wake_window":{"earliest_offset_micros":0,"latest_offset_micros":50_000}
    });
    fs::write(
        report_path.with_file_name("replay-timer-plan.json"),
        serde_json::to_vec(&json!({"inferred":[inferred]})).unwrap(),
    )
    .unwrap();
    fs::write(
        report_path.with_file_name("replay-report-inferred-timers.jsonl"),
        format!("{observed}\n"),
    )
    .unwrap();
    let dispatch = assignments(root);
    assert_dispatch(&dispatch, "policy_review_required", "issue-analyst");
    let task = &dispatch["handoff"]["workflow_action"]["details"]["task"];
    let corrections = root.join(format!(
        ".traffic-e2e/local/timer-plans/{RECORDING_ID}/reviewed.yaml"
    ));
    let mut review = json!({"task_id":task["task_id"],"agent_handle":"timer-analyst",
        "ownership":{"seq":5,"scope":"startup","group":"startup"},"timer_review":{
        "recording_id":RECORDING_ID, "evidence":task["timer_review"]["evidence"],
        "assessment":"The Source read and reconnect both start at seq 5.",
        "disposition":{"kind":"approved"},
        "corrections":[{"observed":observed,"wake_at":5},{"observed":inferred,"wake_at":5}]}});
    assert!(!plan(root, review.clone()).status.success());
    register_task(root, &dispatch, "timer-analyst");
    for (pointer, invalid) in [
        ("/timer_review/recording_id", json!(OTHER_RECORDING_ID)),
        ("/timer_review/evidence", json!("stale")),
        ("/timer_review/corrections/0/observed/wake_at", json!(1)),
        ("/timer_review/corrections/0/wake_at", json!(998)),
        (
            "/timer_review/corrections/1/observed/wake_window/latest_offset_micros",
            json!(60_000),
        ),
    ] {
        let mut wrong = review.clone();
        *wrong.pointer_mut(pointer).unwrap() = invalid;
        assert!(!plan(root, wrong).status.success());
        assert!(!corrections.exists());
    }
    let git_state = git(root, &["status", "--porcelain"]);
    let next = successful(plan(root, review.clone()));
    assert_eq!(next["action"]["role"], "api-implementer");
    let gated = successful(command(root, &["run"]));
    assert_eq!(gated["accepted"], false);
    assert_eq!(gated["next"]["command"], json!(["status"]));
    let active = register_implementers(root);
    let startup = group(&active, "startup");
    let finding = &active["handoff"]["policy_findings"]["items"][0];
    assert_eq!(finding["strategy"]["kind"], "timer_plan");
    successful(report(
        root,
        json!({"kind":"policy_checks","group":"startup",
        "assignment_id":startup["assignment_id"], "findings":[finding["id"]],
        "checks":["Compared Source wake position with Target waits"]}),
    ));
    assert!(!command(root, &["run"]).status.success());
    let ready = successful(report(root, window_confirmation(startup, &[7])));
    assert_eq!(
        ready["action"]["details"]["reason"],
        "reviewed_timer_corrections"
    );
    assert_eq!(ready["action"]["command"], json!(["run"]));
    let saved = fs::read(&corrections).unwrap();
    let config: Value = serde_yaml::from_slice(&saved).unwrap();
    assert_eq!(config["learned"][0]["wake_at"], 5);
    assert_eq!(
        config["learned"][1],
        json!({"site":"reconnect","stream":"main","occurrence":1,"consumed_through":0,"wake_at":5}),
    );
    assert_eq!(git_state, git(root, &["status", "--porcelain"]));
    let modified = fs::metadata(&corrections).unwrap().modified().unwrap();
    assert_eq!(ready, successful(plan(root, review.clone())));
    assert_eq!(
        modified,
        fs::metadata(&corrections).unwrap().modified().unwrap()
    );
    assert_eq!(ready["action"], assignments(root)["action"]);

    // Restore the post-acceptance, pre-publication state on disk to exercise recovery.
    let round_path = active_round_file(root);
    let mut round: Value = serde_json::from_slice(&fs::read(&round_path).unwrap()).unwrap();
    round["workflow"]["timer_review"]["delivery"]["publishing"] = json!(true);
    fs::write(&round_path, serde_json::to_vec(&round).unwrap()).unwrap();
    fs::remove_file(&corrections).unwrap();
    assert_eq!(ready["action"], assignments(root)["action"]);
    assert_eq!(saved, fs::read(&corrections).unwrap());
    let next = run_attempt_with_invalid_source(root, &["run"]);
    assert_ne!(attempt["attempt_id"], next["attempt_id"]);
    assert!(!plan(root, review.take()).status.success());
}
