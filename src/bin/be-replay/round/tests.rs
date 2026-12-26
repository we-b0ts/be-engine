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

    let stored: StoredBranchRounds = parse_round(&fs::read(&path).unwrap(), &path).unwrap();
    let (active, inactive, backlog) = stored.into_parts(|workflow| workflow);
    assert!(active.attempted_engines.is_empty());
    assert!(active.api_inventory.is_none());
    assert!(backlog.is_none());
    let archived: Round = serde_json::from_str(inactive["20261125131021"].get()).unwrap();
    assert_eq!(archived.recording_id, "20261125131021");

    active.store(&path, inactive).unwrap();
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
    git(&repo.root, &["switch", "-qc", branch]);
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

    // A status change only needs the archived binding. Check that accepting a
    // receipt can preserve an unrelated workflow even when it cannot decode it.
    let lock = repo.lock().unwrap();
    let mut round = repo.read_round().unwrap().unwrap();
    round.attempted_engines.insert("current".into());
    repo.save_round(&lock, round).unwrap();
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(saved["inactive"], snapshot["inactive"]);
    assert!(!repo.run_key_available("active-run", active).unwrap());
    assert!(!repo.run_key_available("archived-run", archived).unwrap());
    assert!(repo.run_key_available("different", archived).unwrap());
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
    let mut round: Round = serde_json::from_value(serde_json::json!({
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
    round.bind(SnapshotStamp::read(&path)?.unwrap(), BTreeMap::new())?;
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

fn case_review_branch(root: &Path) -> Result<(Repository, RoundLock, Round)> {
    let mut repo = target(root);
    let branch = "codex/replay";
    git(&repo.root, &["switch", "-qc", branch]);
    repo.branch = Some(branch.into());
    let lock = repo.lock()?;
    persist(
        &repo.round_path(branch),
        &serde_json::json!({
            "branch":branch, "pr_base":repo.pr_base, "base_commit":repo.head,
            "recording_id":"20261125131020", "recording_identity":"fixture",
            "run_key":"run", "workflow":{}, "api_backlog":ApiBacklog::default()
        }),
    )?;
    let round = repo.read_round()?.unwrap();
    Ok((repo, lock, round))
}

fn inventory(cases: u64, groups: u64) -> Vec<RecordedApi> {
    (0..cases)
        .map(|n| {
            let path = format!("/orders/route-{n}");
            RecordedApi {
                api: format!("GET {path}"),
                method: "GET".into(),
                paths: vec![path.clone()],
                requests: 1,
                first_seq: n * 5 + 1,
                case_pattern: Some(path),
                group: Some(format!("group-{}", n % groups)),
            }
        })
        .collect()
}

#[test]
#[ignore = "manual release-mode Replay coordinator measurement"]
fn measure_case_round_updates() -> Result<()> {
    use std::time::Instant;
    for (cases, groups) in [(2_048, 16), (16_384, 16), (16_384, 1)] {
        let temp = tempfile::tempdir()?;
        let (repo, lock, mut round) = case_review_branch(temp.path())?;
        let routes = inventory(cases, groups);
        let begin = Instant::now();
        round
            .workflow
            .start_case_review(&repo.root, &repo.head, &routes)?;
        let init = begin.elapsed();
        repo.save_round(&lock, round)?;
        let start = Instant::now();
        let mut round = repo.read_round()?.unwrap();
        let load = start.elapsed();
        assert_eq!(
            round
                .workflow
                .case_for_sequence(routes.last().unwrap().first_seq)
                .unwrap()
                .api,
            routes.last().unwrap().api
        );
        round.attempted_engines.insert("benchmark-engine".into());
        let start = Instant::now();
        let saved = repo.save_round(&lock, round)?;
        let save = start.elapsed();
        assert!(saved.attempted_engines.contains("benchmark-engine"));
        let check = repo.read_round()?.unwrap();
        assert_eq!(check.attempted_engines, saved.attempted_engines);
        assert_eq!(
            check.workflow.pending_case_deliveries().len(),
            cases as usize
        );
        println!(
            "cases={cases} groups={groups} init_ms={:.3} load_ms={:.3} save_ms={:.3} update_ms={:.3}",
            init.as_secs_f64() * 1000.0,
            load.as_secs_f64() * 1000.0,
            save.as_secs_f64() * 1000.0,
            (load + save).as_secs_f64() * 1000.0
        );
    }
    Ok(())
}

#[test]
fn modified_case_files_invalidate_both_status_caches_and_pending_saves() -> Result<()> {
    for action in ["replace", "remove", "overwrite"] {
        let temp = tempfile::tempdir()?;
        let (repo, lock, mut round) = case_review_branch(temp.path())?;
        round
            .workflow
            .start_case_review(&repo.root, &repo.head, &inventory(32, 2))?;
        let pending = repo.save_round(&lock, round)?;
        let canonical = repo.round_snapshot_path().unwrap();
        let initial = fs::read(&canonical)?;
        let index = repo
            .rounds_dir()
            .join("api-cases")
            .read_dir()?
            .next()
            .unwrap()?
            .path();
        let mut cache = RoundInspectionCache::default();
        let current = repo.inspect_round(None, &mut cache)?.0.unwrap();
        cache.retain(current);
        assert!(repo.status_checkpoint(None)?.is_some());
        let mut changed = fs::read(&index)?;
        let start = changed.windows(5).position(|key| key == b"route").unwrap();
        changed[start] = b'R';
        match action {
            "replace" => {
                let replacement = index.with_extension("replacement");
                fs::write(&replacement, changed)?;
                fs::rename(replacement, &index)?;
            }
            "remove" => fs::remove_file(&index)?,
            "overwrite" => fs::write(&index, changed)?,
            _ => unreachable!(),
        }
        assert!(repo.status_checkpoint(None)?.is_none(), "{action}");
        let error = repo.inspect_round(None, &mut cache).unwrap_err();
        if action == "remove" {
            assert!(error.is::<MissingCaseIndex>(), "{error}");
        } else {
            assert!(error.to_string().contains("index changed"), "{error}");
        }
        assert!(repo.save_round(&lock, pending).is_err(), "{action}");
        assert_eq!(initial, fs::read(&canonical)?);
    }
    Ok(())
}

#[test]
fn save_does_not_overwrite_a_later_update_with_the_same_identity() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, lock, mut earlier) = case_review_branch(target.path())?;
    let mut current = repo.read_round()?.unwrap();
    current.attempted_engines.insert("later".into());
    let current = repo.save_round(&lock, current)?;
    assert!(
        repo.publish_actions(&lock, &earlier, StatusDecisions::default())
            .is_err()
    );
    earlier.attempted_engines.insert("earlier".into());
    let error = repo.save_round(&lock, earlier).unwrap_err();
    assert!(error.to_string().contains("round changed"), "{error}");
    let stored = repo.read_round()?.unwrap();
    assert_eq!(stored.attempted_engines, current.attempted_engines);
    // The returned snapshot supports another transition under the same lock.
    repo.save_round(&lock, current)?;
    Ok(())
}
