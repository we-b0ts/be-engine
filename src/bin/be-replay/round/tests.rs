use std::process::Command;

use super::*;

fn git(root: &Path, args: &[&str]) {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn target(root: &Path) -> Repository {
    git(root, &["init", "-q", "-b", "dev-migration"]);
    git(
        root,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "--allow-empty",
            "-qm",
            "base",
        ],
    );
    fs::write(root.join(".gitignore"), "/.traffic-e2e/local/\n").unwrap();
    let (branch, head) = git::checkout(root).unwrap();
    Repository {
        root: root.into(),
        branch,
        pr_base: "dev-migration".to_string(),
        head,
    }
}

#[test]
fn active_replay_blocks_confirmed_branch_switch() {
    let target = tempfile::tempdir().unwrap();
    let mut repo = self::target(target.path());
    let lock = repo.lock().unwrap();
    let active = open_lock(&internal_runtime::root(&repo.root).join("event-replay.lock")).unwrap();
    active.try_lock().unwrap();
    let error = repo
        .select_round(
            &lock,
            Recording {
                id: "20261125131020".to_owned(),
                root: target.path().to_owned(),
                identity: "fixture".to_owned(),
            },
            true,
            None,
        )
        .unwrap_err();
    assert!(error.to_string().contains("another event Replay is active"));
    assert!(repo.on_base());
    assert_eq!(
        git::checkout(&repo.root).unwrap().0.as_deref(),
        Some("dev-migration")
    );
    assert!(!repo.rounds_dir().exists());
}

#[test]
fn stale_checkout_and_concurrent_mutations_are_rejected() {
    let target = tempfile::tempdir().unwrap();
    let repo = self::target(target.path());
    let lock = repo.lock().unwrap();
    let error = repo.lock().err().expect("exclusive mutation lock");
    assert!(
        error
            .to_string()
            .contains("another be-replay operation is active")
    );
    drop(lock);
    git(&repo.root, &["switch", "-qc", "already-selected"]);
    let error = repo.lock().err().expect("checkout changed");
    assert!(error.to_string().contains("Target checkout changed"));
}

#[test]
fn legacy_round_snapshot_retains_flat_layout_and_numeric_sequences() {
    let target = tempfile::tempdir().unwrap();
    let path = target.path().join("round.json");
    let active = serde_json::json!({
        "branch": "replay",
        "pr_base": "main",
        "base_commit": "commit",
        "recording_id": "20261125131020",
        "recording_identity": "active",
        "run_key": "run",
        "workflow": {
            "window": {"from_seq": 1, "through_seq": 9, "exchanges": [[3, 2]]}
        }
    });
    let mut inactive = active.clone();
    inactive["recording_id"] = serde_json::json!("20261125131021");
    let mut snapshot = active;
    snapshot["inactive"] = serde_json::json!({"20261125131021": inactive});
    fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();

    let rounds = read_rounds(&path).unwrap().unwrap();
    assert!(rounds.active.attempted_engines.is_empty());
    assert!(rounds.active.api_inventory.is_none());
    assert!(rounds.api_backlog.is_none());
    assert_eq!(
        rounds.inactive["20261125131021"].recording_id,
        "20261125131021"
    );

    persist(&path, &rounds).unwrap();
    let stored: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(stored["recording_id"], "20261125131020");
    assert_eq!(
        stored["workflow"]["window"]["exchanges"],
        serde_json::json!([[3, 2]])
    );
    assert!(stored.get("active").is_none());
}

#[test]
fn round_inspection_only_decodes_the_selected_workflow() {
    let target = tempfile::tempdir().unwrap();
    let mut repo = self::target(target.path());
    let branch = "codex/replay";
    repo.branch = Some(branch.into());
    let path = repo.round_path(branch);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let active = "20261125131020";
    let archived = "20261125131021";
    let snapshot = serde_json::json!({
        "branch": branch,
        "pr_base": repo.pr_base,
        "base_commit": repo.head,
        "recording_id": active,
        "recording_identity": "active",
        "run_key": "active-run",
        "workflow": {},
        "api_backlog": ApiBacklog::default(),
        "inactive": {
            (archived): {
                "branch": branch,
                "pr_base": repo.pr_base,
                "base_commit": repo.head,
                "recording_id": archived,
                "recording_identity": "archive",
                "run_key": "archived-run",
                "workflow": false
            }
        }
    });
    let bytes = serde_json::to_vec(&snapshot).unwrap();
    fs::write(&path, &bytes).unwrap();

    let (current, needs_switch) = repo.inspect_round(None).unwrap();
    assert!(!needs_switch);
    assert_eq!(current.unwrap().recording_id, active);
    let location = repo
        .inspect_round_location(Some(archived))
        .unwrap()
        .unwrap();
    assert_eq!(location.recording_id, archived);
    assert_eq!(location.run_key, "archived-run");
    assert!(repo.inspect_round(Some(archived)).is_err());
    assert_eq!(fs::read(&path).unwrap(), bytes);
}
