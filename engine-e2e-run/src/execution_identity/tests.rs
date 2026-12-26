use super::*;
use std::process::Command;

#[test]
fn code_fingerprint_tracks_configured_managed_sibling() {
    let repository = tempfile::tempdir().unwrap();
    let target = repository.path().join("backend-rs-intra");
    let sibling = repository.path().join("backend-rs");
    fs::create_dir_all(target.join("src")).unwrap();
    fs::create_dir_all(sibling.join("src")).unwrap();
    crate::test_support::install_project_config(
        &target,
        "integration",
        crate::test_support::managed_test_recorder(),
        Some(serde_json::json!([])),
    );
    crate::test_support::set_managed_paths(&target, &["../backend-rs"]);
    fs::write(target.join("src/lib.rs"), "pub fn private() {}\n").unwrap();
    fs::write(sibling.join("src/lib.rs"), "pub fn public() {}\n").unwrap();
    git_ok(repository.path(), &["init", "-q", "-b", "integration"]);
    git_ok(
        repository.path(),
        &["config", "user.email", "test@example.com"],
    );
    git_ok(
        repository.path(),
        &["config", "user.name", "Traffic E2E Test"],
    );
    git_ok(repository.path(), &["add", "."]);
    git_ok(repository.path(), &["commit", "-m", "baseline"]);

    let baseline = code_fingerprint(&target).unwrap();
    let review = review_fingerprint(&target).unwrap();
    let verification = repository_fingerprint(&target).unwrap();
    let replay = replay_identity(&target).unwrap();
    let head = Command::new("git")
        .current_dir(&target)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert!(head.status.success());
    let head = std::str::from_utf8(&head.stdout).unwrap().trim();

    let reviewed = target.join(REVIEWED_POLICY_PATH);
    fs::write(&reviewed, "version: 1\nstrategies: []\n").unwrap();
    assert_eq!(code_fingerprint(&target).unwrap(), baseline);
    assert_eq!(review_fingerprint(&target).unwrap(), review);
    assert_eq!(repository_fingerprint(&target).unwrap(), verification);
    assert_eq!(replay_identity(&target).unwrap(), replay);
    assert!(matches_revision(&target, head).unwrap());
    git_ok(repository.path(), &["add", "."]);
    git_ok(
        repository.path(),
        &["commit", "-qm", "review automatic strategies"],
    );
    assert_eq!(repository_fingerprint(&target).unwrap(), verification);
    assert!(matches_revision(&target, head).unwrap());

    let sibling_review = sibling.join(REVIEWED_POLICY_PATH);
    fs::create_dir_all(sibling_review.parent().unwrap()).unwrap();
    fs::write(&sibling_review, "version: 1\nstrategies: []\n").unwrap();
    assert_ne!(code_fingerprint(&target).unwrap(), baseline);
    assert!(!matches_revision(&target, head).unwrap());
    fs::remove_file(sibling_review).unwrap();

    fs::write(
        sibling.join("src/lib.rs"),
        "pub fn public() { println!(\"changed\"); }\n",
    )
    .unwrap();

    assert_ne!(code_fingerprint(&target).unwrap(), baseline);
}

fn git_ok(repository: &Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(repository)
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "git command failed: {args:?}");
}
