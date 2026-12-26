use std::process::Command;

use super::*;
use crate::handoff::coordinator::{ActionContext, Decision};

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
        quality_check: "cargo-clippy".into(),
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

    let mut cache = RoundInspectionCache::default();
    let (current, needs_switch) = repo.inspect_round(None, &mut cache).unwrap();
    assert!(!needs_switch);
    assert_eq!(current.unwrap().recording_id, active);
    let location = repo
        .inspect_round_location(Some(archived))
        .unwrap()
        .unwrap();
    assert_eq!(location.recording_id, archived);
    assert_eq!(location.run_key, "archived-run");
    assert!(repo.inspect_round(Some(archived), &mut cache).is_err());
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[test]
fn round_watch_reloads_after_a_coordinator_receipt_or_snapshot_replacement() -> Result<()> {
    let target = tempfile::tempdir()?;
    let mut repo = self::target(target.path());
    let branch = "codex/replay";
    git(&repo.root, &["switch", "-qc", branch]);
    repo.branch = Some(branch.into());
    let lock = repo.lock()?;
    let path = repo.round_path(branch);
    let context = ActionContext {
        branch,
        recording_id: "20261125131020",
        run_key: "run",
        head: &repo.head,
        attempt: None,
    };
    let mut snapshot = serde_json::json!({
        "branch": branch,
        "pr_base": repo.pr_base,
        "base_commit": repo.head,
        "recording_id": "20261125131020",
        "recording_identity": "fixture",
        "run_key": "run",
        "workflow": {},
        "api_backlog": ApiBacklog::default()
    });
    persist(&path, &snapshot)?;
    let mut cache = RoundInspectionCache::default();
    let (round, _) = repo.inspect_round(None, &mut cache)?;
    let round = round.unwrap();
    let original_cursor = round.workflow.coordinator.cursor();
    cache.retain(round);
    assert!(repo.status_checkpoint(None)?.is_none());

    let mut updated = repo.read_round()?.unwrap();
    updated.workflow.coordinator.publish(
        &context,
        &Decision::Action(serde_json::json!({"kind":"submit_delivery"})),
    )?;
    let updated_cursor = updated.workflow.coordinator.cursor();
    assert_ne!(original_cursor, updated_cursor);
    repo.publish_actions(&lock, &updated, StatusDecisions::default())?;

    let (read, _) = repo.inspect_round(None, &mut cache)?;
    let read = read.unwrap();
    assert_eq!(read.workflow.coordinator.cursor(), updated_cursor);
    cache.retain(read);
    let checkpoint = repo.status_checkpoint(None)?.unwrap();
    assert_eq!(checkpoint.coordinator.cursor(), updated_cursor);

    snapshot["base_commit"] = serde_json::json!("replacement");
    persist(&path, &snapshot)?;
    assert!(repo.status_checkpoint(None)?.is_none());
    let (read, _) = repo.inspect_round(None, &mut cache)?;
    let read = read.unwrap();
    assert_eq!(read.base_commit, "replacement");
    assert_eq!(read.workflow.coordinator.cursor(), original_cursor);
    Ok(())
}

#[test]
fn running_status_checkpoint_publishes_worker_actions_without_reading_workflow() -> Result<()> {
    let target = tempfile::tempdir()?;
    let mut repo = self::target(target.path());
    let branch = "codex/replay";
    git(&repo.root, &["switch", "-qc", branch]);
    repo.branch = Some(branch.into());
    let lock = repo.lock()?;
    let assignment_id = Uuid::from_u128(1);
    let round: Round = serde_json::from_value(serde_json::json!({
        "branch":branch, "pr_base":repo.pr_base, "base_commit":repo.head,
        "recording_id":"20261125131020", "recording_identity":"fixture", "run_key":"run",
        "workflow":{
            "groups":{"work":{"group":{
                "base_commit":repo.head, "assignment":{"id":assignment_id,"slot":0},
                "items":[{"scope":"fixture","sequences":[1,2,3]}]
            }}}
        }
    }))?;
    let path = repo.round_path(branch);
    // This fixture makes a full workflow read fail. The stamped running
    // projection carries everything the reader needs for the worker action.
    persist(&path, &serde_json::json!({"workflow":null}))?;
    repo.publish_actions(&lock, &round, StatusDecisions::default())?;
    assert!(repo.status_checkpoint(Some("20261125131021"))?.is_none());
    let mut checkpoint = repo.status_checkpoint(None)?.unwrap();
    assert_eq!(checkpoint.location().recording_id, round.recording_id);
    assert_eq!(checkpoint.location().run_key, round.run_key);
    let action = checkpoint.next_worker().unwrap();
    assert_eq!(action["kind"], "dispatch_agent");
    assert_eq!(action["task_id"], assignment_id.simple().to_string());
    let raw = serde_json::json!({"kind":"wait_required"});
    let decision = round.workflow.coordinator_action(&raw);
    assert!(matches!(&decision, Decision::Action(actual) if actual == &action));
    let context = ActionContext {
        branch,
        recording_id: "20261125131020",
        run_key: "run",
        head: &repo.head,
        attempt: Some("attempt"),
    };
    assert!(checkpoint.coordinator.publish(&context, &decision)?);
    repo.publish_checkpoint_actions(&lock, &checkpoint)?;
    let mut reread = repo.status_checkpoint(None)?.unwrap();
    assert_eq!(reread.next_worker().unwrap(), action);
    assert_eq!(reread.coordinator.cursor(), checkpoint.coordinator.cursor());
    assert!(!reread.coordinator.publish(&context, &decision)?);
    Ok(())
}
