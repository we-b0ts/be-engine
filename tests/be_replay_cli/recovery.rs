//! Recovery across independent CLI processes and interrupted coordinator calls.
use super::*;

async fn grouping(root: &Path) -> Value {
    configure(root);
    seal_events_with_apis(&recording_dir(root), &[(800, "GET", "/uncatalogued")]).await;
    let status = confirm_recording(root);
    assert_eq!(status["action"]["kind"], "dispatch_agent");
    assert_eq!(status["action"]["role"], "issue-analyst");
    status
}

fn status(root: &Path) -> Value {
    successful(command(root, &["status"]))
}

fn expire_observation(root: &Path, task: &Value, timestamp: &str) {
    let path = active_round_file(root).with_extension("actions");
    let mut checkpoint: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let id = task["action"]["task_id"].as_str().unwrap();
    checkpoint["coordinator"]["observations"][id]["checked"] = json!(timestamp);
    fs::write(&path, serde_json::to_vec(&checkpoint).unwrap()).unwrap();
}

#[tokio::test]
async fn corrupt_action_cache_replays_the_same_dispatch_and_preserves_accepted_receipts() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let original = grouping(root).await;
    let canonical = active_round_file(root);
    let checkpoint = canonical.with_extension("actions");
    let initial = fs::read(&canonical).unwrap();
    fs::write(&checkpoint, br#"{"snapshot":"#).unwrap();
    let restored = status(root);
    assert_eq!(restored["action"], original["action"]);
    assert_eq!(restored["action_cursor"], original["action_cursor"]);
    assert_eq!(initial, fs::read(&canonical).unwrap());
    let _: Value = serde_json::from_slice(&fs::read(&checkpoint).unwrap()).unwrap();

    let mut receipt = original["action"]["next"]["receipt"].clone();
    receipt["agent_handle"] = json!("existing-runtime-handle");
    let waiting = successful(report(root, receipt.clone()));
    assert!(waiting["action"].is_null());
    let accepted = fs::read(&canonical).unwrap();
    fs::write(&checkpoint, b"invalid cached data").unwrap();
    let duplicate = successful(report(root, receipt.clone()));
    assert_eq!(waiting["action_cursor"], duplicate["action_cursor"]);
    assert_eq!(accepted, fs::read(&canonical).unwrap());
    receipt["agent_handle"] = json!("unrelated-handle");
    assert!(!report(root, receipt).status.success());

    // A damaged authoritative round cannot be repaired from a cached projection.
    fs::write(&canonical, b"invalid authoritative data").unwrap();
    assert!(!command(root, &["status"]).status.success());
}

#[tokio::test]
async fn recording_a_dispatch_wakes_watchers_even_when_the_next_step_is_waiting() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let action = grouping(root).await;
    let cursor = action["action_cursor"].as_str().unwrap();
    let waiting = register_task(root, &action, "analyst-a");
    assert_ne!(waiting["action_cursor"], cursor);
    let updated = successful(command(
        root,
        &["status", "--after", cursor, "--wait", "0s"],
    ));
    assert_eq!(updated["action_cursor"], waiting["action_cursor"]);
    assert!(updated.get("timed_out").is_none());
    assert!(updated["action"].is_null());
    assert_eq!(updated["watch"]["reason"], "awaiting_agent");
    assert_eq!(updated["watch"]["task_id"], action["action"]["task_id"]);
    let cmd = updated["watch"]["command"].as_array().unwrap();
    let mut args: Vec<_> = cmd.iter().map(|v| v.as_str().unwrap()).collect();
    assert_eq!(args.first(), Some(&"status"));
    assert_eq!(args.pop(), Some("30s"));
    args.push("0s");
    let timeout = successful(command(root, &args));
    assert_eq!(timeout["timed_out"], true);
    assert_eq!(timeout["watch"], updated["watch"]);
    assert_eq!(timeout["action_cursor"], updated["action_cursor"]);
}

#[tokio::test]
async fn late_runtime_exit_cannot_erase_an_independently_recorded_delivery() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let task = grouping(root).await;
    register_task(root, &task, "analyst");
    expire_observation(root, &task, "2000-01-01T00:00:00Z");
    let check = status(root);
    assert_eq!(check["action"]["kind"], "check_agent");
    let mut late = check["action"]["next"]["receipt"].clone();
    late["state"] = json!("exited");
    let path = root.join("completed-findings.json");
    let delivered = json!({"kind":"task_status", "task_id":task["action"]["task_id"],
        "agent_handle":"analyst", "state":"delivered", "artifact":path});
    let ready = successful(report(root, delivered.clone()));
    assert_eq!(ready["action"]["kind"], "submit_delivery");
    assert!(!report(root, late.clone()).status.success());
    late.as_object_mut().unwrap().remove("action_cursor");
    assert!(!report(root, late).status.success());
    assert_eq!(status(root)["action"], ready["action"]);
    assert_eq!(
        successful(report(root, delivered))["action"],
        ready["action"]
    );
}

#[tokio::test]
async fn placeholder_handles_and_ambiguous_specialist_artifacts_cannot_be_persisted() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let task = grouping(root).await;
    let mut receipt = task["action"]["next"]["receipt"].clone();
    receipt.as_object_mut().unwrap().remove("action_cursor");
    assert!(!report(root, receipt).status.success());
    register_task(root, &task, "analyst");
    for (state, path) in [
        ("delivered", "relative.json"),
        ("running", "/tmp/not-ready.json"),
        ("delivered", "/tmp/file\nother"),
    ] {
        let receipt = json!({"kind":"task_status","task_id":task["action"]["task_id"],
            "agent_handle":"analyst","state":state,"artifact":path});
        assert!(!report(root, receipt).status.success(), "{state} {path:?}");
    }
    assert!(status(root)["action"].is_null());
}

#[tokio::test]
async fn a_backward_wall_clock_jump_does_not_strand_a_specialist() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let task = grouping(root).await;
    register_task(root, &task, "analyst");
    expire_observation(root, &task, "2999-01-01T00:00:00Z");
    assert_eq!(status(root)["action"]["kind"], "check_agent");
}

fn query(root: &Path, args: &Value) -> Output {
    command(
        root,
        &args
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect::<Vec<_>>(),
    )
}

#[tokio::test]
async fn historical_queries_stay_bound_to_the_selected_recording_run_and_attempt() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    let recording = recording_dir(root);
    seal_events(&recording).await;
    let failed = run_attempt_with_invalid_source(
        root,
        &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
    );
    publish_mismatch(failed.clone(), 5);
    let id = failed["attempt_id"].as_str().unwrap();
    let key = failed["run_key"].as_str().unwrap();
    let historical = successful(command(root, &["status", "--attempt-id", id]));
    assert!(historical["action"].is_null());
    assert!(historical.get("watch").is_none());
    let queries = &historical["failure"]["queries"];
    assert_eq!(
        queries["event"],
        json!(["events", "--seq", "5", "--recording-run-id", RECORDING_ID])
    );
    assert_eq!(
        queries["dependency"],
        json!(["dependency", "5", "--recording-run-id", RECORDING_ID])
    );
    assert_eq!(
        queries["target"],
        json!([
            "target",
            "--attempt",
            id,
            uuid::Uuid::from_u128(2),
            "--run-key",
            key,
            "--recording-run-id",
            RECORDING_ID
        ])
    );
    let other = recording.with_file_name(OTHER_RECORDING_ID);
    seal_events(&other).await;
    successful(command(root, &["switch-recording-id", OTHER_RECORDING_ID]));
    let event = successful(query(root, &queries["event"]));
    assert_eq!(event["events"][0]["sequence"], 5, "{event}");
    let from_other = successful(command(
        root,
        &[
            "status",
            "--recording-run-id",
            RECORDING_ID,
            "--run-key",
            key,
            "--attempt-id",
            id,
        ],
    ));
    assert_eq!(from_other["failure"]["queries"], *queries);
    assert_eq!(status(root)["recording_id"], OTHER_RECORDING_ID);
    // The fixture has no authenticated Target report. Resolve the original
    // attempt and fail there, without consulting or changing the selected round.
    let target = query(root, &queries["target"]);
    assert!(!target.status.success());
    let error = String::from_utf8_lossy(&target.stderr);
    assert!(error.contains("no readable Target report"), "{error}");
    assert_eq!(status(root)["recording_id"], OTHER_RECORDING_ID);
}
