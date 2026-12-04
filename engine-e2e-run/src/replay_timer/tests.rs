use super::*;
use std::os::unix::net::UnixListener;

#[test]
fn diagnostic_retry_uses_the_witnessed_plan_after_the_cache_grows() -> Result<()> {
    let configured = Some(fingerprint(b"configured policy"));
    let witnessed = br#"{"inferred":[{"site":"retry","wake_at":8}]}"#.to_vec();
    let current =
        br#"{"inferred":[{"site":"retry","wake_at":8},{"site":"expiry","wake_at":9}]}"#.to_vec();
    let pinned = || E2eEventSessionTimerPlan {
        configured_fingerprint: configured.clone(),
        frozen: witnessed.clone(),
    };
    assert_eq!(
        select_frozen_plan(&configured, current.clone(), Some(pinned()))?,
        witnessed
    );
    assert_eq!(
        select_frozen_plan(&configured, current.clone(), None)?,
        current
    );
    assert!(select_frozen_plan(&None, current, Some(pinned())).is_err());
    Ok(())
}

#[test]
fn session_plan_uses_only_its_recording_and_preserves_explicit_overrides() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let local = root.join(".traffic-e2e/local");
    fs::create_dir_all(&local)?;
    fs::write(local.join("timer-plan-first.json"), b"one")?;
    fs::write(root.join("override.json"), b"two")?;

    assert_eq!(resolve_plan(root, "first", None)?, Some(b"one".to_vec()));
    assert_eq!(resolve_plan(root, "second", None)?, None);
    assert_eq!(resolve_plan(root, "../first", None)?, None);
    assert_eq!(
        resolve_plan(root, "first", Some(OsStr::new("override.json")))?,
        Some(b"two".to_vec())
    );
    assert!(resolve_plan(root, "first", Some(OsStr::new("missing"))).is_err());
    assert!(resolve_plan(root, "first", Some(OsStr::new(""))).is_err());
    Ok(())
}

#[test]
fn stages_a_private_plan_and_shares_only_the_timer_socket_with_target() {
    let plan = br#"{"cases":{"case":[]}}"#;
    let staged = ManagedTimer::stage(Some(plan)).unwrap();
    let plan_path = staged.plan.as_ref().unwrap();
    let directory = staged.directory.clone();
    assert_eq!(
        staged.replay_args(),
        [
            std::ffi::OsStr::new("--timer-socket"),
            staged.socket.as_os_str(),
            std::ffi::OsStr::new("--timer-plan"),
            plan_path.as_os_str(),
        ]
    );
    assert_eq!(fs::read(plan_path).unwrap(), plan);
    assert_eq!(
        fs::metadata(&directory).unwrap().mode() & 0o777,
        PRIVATE_DIR_MODE
    );
    assert_eq!(
        fs::metadata(plan_path).unwrap().mode() & 0o777,
        PRIVATE_FILE_MODE
    );
    let _listener = UnixListener::bind(&staged.socket).unwrap();
    fs::set_permissions(&staged.socket, Permissions::from_mode(PRIVATE_FILE_MODE)).unwrap();
    let socket = staged.socket_for_target().unwrap();
    assert_eq!(socket, staged.socket);
    assert_eq!(
        fs::metadata(socket).unwrap().mode() & 0o777,
        MOUNTED_SOCKET_MODE
    );
    assert_eq!(
        fs::metadata(&directory).unwrap().mode() & 0o777,
        PRIVATE_DIR_MODE
    );
    drop(staged);
    assert!(!directory.exists());
}

#[test]
fn never_opens_a_socket_outside_a_private_directory() {
    let staged = ManagedTimer::stage(None).unwrap();
    assert_eq!(
        staged.replay_args(),
        [OsStr::new("--timer-socket"), staged.socket.as_os_str()]
    );
    let _listener = UnixListener::bind(&staged.socket).unwrap();
    fs::set_permissions(&staged.socket, Permissions::from_mode(PRIVATE_FILE_MODE)).unwrap();
    fs::set_permissions(&staged.directory, Permissions::from_mode(0o755)).unwrap();

    assert!(staged.socket_for_target().is_err());
    assert_eq!(
        fs::metadata(&staged.socket).unwrap().mode() & 0o777,
        PRIVATE_FILE_MODE
    );
}

#[test]
fn rejects_oversized_plan_files() {
    let oversized = tempfile::NamedTempFile::new().unwrap();
    oversized
        .as_file()
        .set_len(MAX_PLAN_BYTES as u64 + 1)
        .unwrap();
    assert!(
        read_plan_file(oversized.path())
            .unwrap_err()
            .to_string()
            .contains("too large")
    );
}

#[test]
fn project_corrections_combine_with_each_recordings_checkpoints() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let local = dir.path().join(".traffic-e2e/local");
    fs::create_dir_all(&local)?;
    fs::write(
        local.join("timer-plan-first.json"),
        br#"{"cases":{"case":[{}]}}"#,
    )?;
    fs::write(
        dir.path().join(POLICY_PATH),
        "version: 1\nsites: {expiry: {offset_ms: 7}}",
    )?;
    let first: serde_json::Value =
        serde_json::from_slice(&read_plan(dir.path(), "first")?.unwrap())?;
    let second: serde_json::Value =
        serde_json::from_slice(&read_plan(dir.path(), "second")?.unwrap())?;
    assert_eq!(first["cases"]["case"].as_array().unwrap().len(), 1);
    assert!(second.get("cases").is_none());
    assert_eq!(first["reviewed_policy"], second["reviewed_policy"]);
    assert_eq!(second["reviewed_policy"]["sites"]["expiry"]["offset_ms"], 7);
    Ok(())
}
