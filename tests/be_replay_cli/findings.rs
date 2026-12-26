//! A completed timeline can still have multiple failed contracts.
use super::*;

async fn attempt(root: &Path) -> Value {
    configure(root);
    fs::write(root.join(".traffic-e2e/apis.yaml"), "items: [/items]\n").unwrap();
    commit_catalog(root);
    seal_event_fixture(&recording_dir(root), &[(800, "GET", "/items")], &[], true).await;
    run_attempt_with_invalid_source(
        root,
        &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
    )
}

fn publish_findings(attempt: &mut Value) {
    let evidence = Path::new(attempt["progress"].as_str().unwrap())
        .with_file_name("deferred-response-findings.jsonl");
    fs::write(
        &evidence,
        concat!(
            "{\"sequence\":11,\"kind\":\"response_optional\",\"pointer\":\"/a\",\"source\":\"null\",\"target\":\"missing\"}\n",
            "{\"sequence\":11,\"kind\":\"response_optional\",\"pointer\":\"/b\",\"source\":\"missing\",\"target\":\"empty_string\"}\n"
        ),
    )
    .unwrap();
    attempt["events"] = json!({
        "total":13, "matched":13, "last_sequence":13, "complete":true,
        "deferred_findings":{"first_sequence":11, "count":2, "retained":2, "bytes":fs::metadata(&evidence).unwrap().len(), "evidence":evidence}
    });
    attempt["phase"] = json!("finalizing");
    attempt["error"] = json!("Replay found 2 deferred differences starting at sequence 11");
    attempt["apis"] = json!({"verified":0,"total":1});
    attempt["cases"] = json!({"completed":1,"total":1});
    persist_attempt(attempt);
}

fn arguments(args: &Value) -> Vec<&str> {
    args.as_array()
        .unwrap()
        .iter()
        .map(|arg| arg.as_str().unwrap())
        .collect()
}

fn query(root: &Path, args: &Value) -> Value {
    successful(command(root, &arguments(args)))
}

#[tokio::test]
async fn a_complete_failed_timeline_keeps_the_first_repair_and_its_case_query() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut registered = attempt(root).await;
    publish_findings(&mut registered);

    let status = successful(command(root, &["status"]));
    assert_eq!(status["failure"]["seq"], 11, "{status}");
    assert_eq!(status["failure"]["seq_role"], "first_finding");
    assert!(status["failure"].get("expected").is_none());
    assert_eq!(status["case_review"]["owner"]["case_request_seq"], 8);
    assert_eq!(status["case_review"]["owner"]["group"], "items");
    assert_eq!(status["case_review"]["pending_cases"], 1);
    let source = query(root, &status["failure"]["queries"]["event"]);
    assert_eq!(source["events"][0]["sequence"], 11);
    let members = command(root, &arguments(&status["failure"]["queries"]["case"]));
    assert!(members.status.success());
    assert_eq!(members.stdout, b"8\n9\n10\n11\n");

    let task = query(root, &status["action"]["query"]);
    assert_eq!(task["failure"], status["failure"]);
    let history = successful(command(
        root,
        &[
            "status",
            "--attempt-id",
            registered["attempt_id"].as_str().unwrap(),
        ],
    ));
    assert_eq!(history["failure"]["seq"], 11);
    assert_eq!(
        history["failure"]["queries"]["event"],
        status["failure"]["queries"]["event"]
    );
    assert!(history["action"].is_null());
}

#[tokio::test]
async fn foreground_failure_explains_the_same_fault_as_its_registered_status() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    let recording = recording_dir(root);
    seal_events(&recording).await;
    fs::write(recording.join("events.tsv"), b"broken\n").unwrap();
    let output = command(
        root,
        &[
            "run",
            "--wait",
            "--user-confirm",
            "--recording-run-id",
            RECORDING_ID,
        ],
    );
    assert!(!output.status.success());
    let run: Value = serde_json::from_slice(&output.stdout).unwrap();
    let status = successful(command(root, &["status"]));
    assert_eq!(
        run["session"]["attempt_id"],
        status["session"]["attempt_id"]
    );
    assert!(status["failure"]["reason"].is_string());
    assert_eq!(run["failure"], status["failure"]);
}
