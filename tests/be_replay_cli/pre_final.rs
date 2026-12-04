use super::*;

fn status(root: &Path) -> Value {
    successful(command(root, &["status"]))
}

fn publish_counts(attempt: &Value) {
    let path =
        Path::new(attempt["progress"].as_str().unwrap()).with_file_name("event-api-counts.json");
    fs::write(path, br#"{"GET /one":{"recorded":1,"verified":1}}"#).unwrap();
}

#[tokio::test]
async fn checked_candidates_replay_only_when_changed_and_complete_after_progress_commit() {
    for changed in [false, true] {
        let target = tempfile::tempdir().unwrap();
        let root = target.path();
        configure(root);
        fs::write(root.join(".traffic-e2e/apis.yaml"), "one: [/one]\n").unwrap();
        commit_catalog(root);
        seal_events_with_apis(&recording_dir(root), &[(800, "GET", "/one")]).await;
        let first = run_as_passed(
            run_attempt_with_invalid_source(
                root,
                &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
            ),
            1,
        );
        publish_counts(&first);

        let waiting = status(root);
        let task = waiting["action"]["task_id"].as_str().unwrap();
        assert_eq!(waiting["state"], "pre_final");
        assert_eq!(waiting["action"]["role"], "code-integrator");
        assert_eq!(waiting["action"]["task_type"], "pre-final");
        register_task(root, &waiting, "integrator");
        let review = |quality_check: &str| {
            command(
                root,
                &[
                    "review",
                    "check",
                    "--task-id",
                    task,
                    "--agent-handle",
                    "integrator",
                    "--quality-check",
                    quality_check,
                ],
            )
        };
        assert!(!review("other-tool").status.success());
        if changed {
            fs::create_dir(root.join("src")).unwrap();
            fs::write(root.join("src/lib.rs"), "// line\n".repeat(1001)).unwrap();
            git(root, &["add", "src/lib.rs"]);
            git(
                root,
                &[
                    "commit",
                    "-qm",
                    "candidate needing a code organization repair",
                ],
            );
            let rejected = review("cargo-clippy");
            assert!(!rejected.status.success());
            let findings: Value = serde_json::from_slice(&rejected.stdout).unwrap();
            assert_eq!(findings["status"], "changes_required");
            assert!(
                findings["findings"][0]["message"]
                    .as_str()
                    .unwrap()
                    .contains("1001 lines")
            );
            fs::write(root.join("src/lib.rs"), "pub fn verified() {}\n").unwrap();
            git(root, &["add", "src/lib.rs"]);
            git(root, &["commit", "-qm", "pre-final repair"]);
            assert_eq!(status(root)["state"], "pre_final");
            assert!(!command(root, &["run"]).status.success());
        }
        let commit = git(root, &["rev-parse", "HEAD"]);
        let receipt =
            json!({"kind":"pre_final","task_id":task,"agent_handle":"integrator","commit":commit});
        assert!(!report(root, receipt).status.success());
        let check = successful(review("cargo-clippy"));
        assert_eq!(check["status"], "passed");
        assert_eq!(check["quality"]["commands"], json!([]));
        let mut stale = check["receipt"].clone();
        stale["commit"] = json!("unreviewed");
        assert!(!report(root, stale).status.success());
        let next = successful(report(root, check["receipt"].clone()));
        let attempt = if changed {
            assert_eq!(next["action"]["kind"], "advance_required");
            let replayed = run_as_passed(run_attempt_with_invalid_source(root, &["run"]), 1);
            assert_eq!(replayed["target_commit"], commit);
            assert_ne!(replayed["attempt_id"], first["attempt_id"]);
            publish_counts(&replayed);
            replayed
        } else {
            assert_eq!(next["action"]["kind"], "publish_progress_required");
            first
        };
        assert_eq!(
            status(root)["action"]["command"],
            json!(["publish-progress"])
        );
        successful(command(root, &["publish-progress"]));
        let path = ".traffic-e2e/progress.yaml";
        assert_eq!(status(root)["action"]["kind"], "progress_commit_required");
        git(root, &["add", path]);
        assert_eq!(status(root)["action"]["kind"], "progress_commit_required");
        git(
            root,
            &["commit", "-qm", "publish verification progress", "--", path],
        );
        let done = status(root);
        assert_eq!(done["state"], "complete");
        assert_eq!(done["action"]["kind"], "complete");
        assert_eq!(done["session"]["attempt_id"], attempt["attempt_id"]);
        assert!(!command(root, &["run"]).status.success());
    }
}
