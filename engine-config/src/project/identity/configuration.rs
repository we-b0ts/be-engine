//! Git state of managed project configuration.
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};

use super::REVIEWED_POLICY_PATH;

#[derive(Debug)]
pub struct ConfigurationChange {
    pub path: String,
    pub status: String,
}

/// Return staged, unstaged and untracked changes to managed configuration.
/// Paths are relative to the Target, which may be nested in a Git checkout.
pub fn configuration_changes(target_root: &Path) -> Result<Vec<ConfigurationChange>> {
    let target_root = std::fs::canonicalize(target_root)?;
    let target_prefix = git_target_prefix(&target_root)?;
    let paths = configuration_paths(&target_root)?;
    let output = Command::new("git")
        .arg("--no-optional-locks")
        .arg("-C")
        .arg(&target_root)
        .args([
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
            "--ignored=matching",
            "--no-renames",
            "-z",
            "--",
        ])
        .args(paths.iter().map(|path| format!(":(literal){path}")))
        .output()
        .context("failed to inspect managed configuration changes")?;
    ensure!(
        output.status.success(),
        "cannot inspect managed configuration changes: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|record| !record.is_empty())
        .map(|record| {
            let line = std::str::from_utf8(record)?;
            let path = line.get(3..).context("invalid Git configuration status")?;
            let path = path
                .strip_prefix(&target_prefix)
                .with_context(|| format!("unexpected configuration path {path:?}"))?;
            ensure!(
                paths.iter().any(|configured| configured == path),
                "unexpected configuration path {path:?}"
            );
            Ok(ConfigurationChange {
                path: path.to_owned(),
                status: line[..2].to_owned(),
            })
        })
        .collect()
}

/// Compare revisions across the Git checkout, excluding managed Target configuration.
pub fn configuration_only_between(target_root: &Path, from: &str, to: &str) -> Result<bool> {
    if from == to {
        return Ok(true);
    }
    let target_root = std::fs::canonicalize(target_root)?;
    let paths = configuration_paths(&target_root)?;
    revisions_match_outside(&target_root, from, to, paths.iter().map(String::as_str))
}

/// Compare the whole checkout across revisions, excluding the Target audit file.
pub fn reviewed_policy_only_between(target_root: &Path, from: &str, to: &str) -> Result<bool> {
    if from == to {
        return Ok(true);
    }
    let target_root = std::fs::canonicalize(target_root)?;
    revisions_match_outside(&target_root, from, to, [REVIEWED_POLICY_PATH])
}

/// Compare Replay candidates across commits that publish delivery records.
pub fn delivery_records_only_between(target_root: &Path, from: &str, to: &str) -> Result<bool> {
    if from == to {
        return Ok(true);
    }
    let target_root = std::fs::canonicalize(target_root)?;
    revisions_match_outside(
        &target_root,
        from,
        to,
        [REVIEWED_POLICY_PATH, ".traffic-e2e/progress.yaml"],
    )
}

/// A committed, forward-only build repair to the selected Target's Cargo lockfile.
pub fn cargo_lock_repair_between(target_root: &Path, from: &str, to: &str) -> Result<bool> {
    if from == to {
        return Ok(false);
    }
    let lock = format!("{}Cargo.lock", git_target_prefix(target_root)?);
    let paths = changed_paths(target_root, from, to)?;
    if paths.strip_suffix(&[0]) != Some(lock.as_bytes()) {
        return Ok(false);
    }
    let ancestry = Command::new("git")
        .arg("-C")
        .arg(target_root)
        .args(["merge-base", "--is-ancestor", from, to])
        .output()?;
    if ancestry.status.code() == Some(1) {
        return Ok(false);
    }
    ensure!(
        ancestry.status.success(),
        "cannot check build repair ancestry"
    );
    let entry = super::git_bytes(
        target_root,
        &["ls-tree", "--format=%(objectmode)", to, "--", "Cargo.lock"],
    )?;
    Ok(matches!(entry.as_slice(), b"100644\n" | b"100755\n"))
}

fn revisions_match_outside<'a>(
    target_root: &Path,
    from: &str,
    to: &str,
    excluded_paths: impl IntoIterator<Item = &'a str>,
) -> Result<bool> {
    let target_prefix = git_target_prefix(target_root)?;
    let excluded_paths: Vec<_> = excluded_paths
        .into_iter()
        .map(|path| format!("{target_prefix}{path}"))
        .collect();
    Ok(changed_paths(target_root, from, to)?
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .all(|path| {
            excluded_paths
                .iter()
                .any(|excluded| excluded.as_bytes() == path)
        }))
}

fn changed_paths(target_root: &Path, from: &str, to: &str) -> Result<Vec<u8>> {
    let output = Command::new("git")
        .arg("--no-optional-locks")
        .arg("-C")
        .arg(target_root)
        .args([
            "diff",
            "--name-only",
            "-z",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--no-relative",
            "--ignore-submodules=none",
            "--end-of-options",
            from,
            to,
            "--",
            ":/",
        ])
        .output()
        .context("failed to compare revisions outside managed configuration")?;
    ensure!(
        output.status.success(),
        "cannot compare revisions outside managed configuration: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

fn configuration_paths(target_root: &Path) -> Result<Vec<String>> {
    let mut paths = vec![
        crate::project::session_inputs::TIMER_POLICY.to_owned(),
        ".traffic-e2e/project.yaml".to_owned(),
        crate::config::api_catalog::PATH.to_owned(),
        REVIEWED_POLICY_PATH.to_owned(),
    ];
    // A malformed or deleted project still needs the configuration commit gate.
    // Validation reports the parse failure after that review boundary.
    let policy = super::policy_file(target_root)
        .unwrap_or_else(|_| target_root.join(".traffic-e2e/policy.yaml"));
    let relative = policy
        .strip_prefix(target_root)
        .context("traffic policy is outside the target repository")?;
    paths.push(
        relative
            .to_str()
            .context("traffic policy path is not UTF-8")?
            .to_owned(),
    );
    paths.sort();
    paths.dedup();
    Ok(paths)
}

fn git_target_prefix(target_root: &Path) -> Result<String> {
    let output = Command::new("git")
        .arg("--no-optional-locks")
        .arg("-C")
        .arg(target_root)
        .args(["rev-parse", "--show-prefix"])
        .output()
        .context("failed to resolve managed configuration Git prefix")?;
    ensure!(
        output.status.success(),
        "cannot resolve managed configuration Git prefix: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let prefix = String::from_utf8(output.stdout)?;
    let prefix = prefix.strip_suffix('\n').unwrap_or(&prefix);
    let prefix = prefix.strip_suffix('\r').unwrap_or(prefix);
    Ok(prefix.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn revision_comparison_excludes_only_the_nested_targets_configuration() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let target = root.join("nested");
        let config = target.join(".traffic-e2e");
        fs::create_dir_all(&config)?;
        let policy = config.join("policy.yaml");
        let other_policy = root.join(".traffic-e2e/policy.yaml");
        fs::create_dir_all(other_policy.parent().unwrap())?;
        fs::write(&policy, "# original Target policy\n")?;
        fs::write(&other_policy, "# other policy\n")?;
        let git = |args: &[&str]| -> Result<()> {
            let result = Command::new("git")
                .arg("-C")
                .arg(root)
                .args(args)
                .output()?;
            ensure!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            Ok(())
        };
        git(&["init", "-q"])?;
        git(&["config", "user.name", "Test"])?;
        git(&["config", "user.email", "test@example.com"])?;
        git(&["add", "."])?;
        git(&["commit", "-qm", "baseline"])?;

        fs::write(&policy, "# updated Target policy\n")?;
        let changes = configuration_changes(&target)?;
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].path, ".traffic-e2e/policy.yaml");
        assert_eq!(changes[0].status, " M");
        git(&["commit", "-qam", "authored policy"])?;
        assert!(configuration_only_between(&target, "HEAD^", "HEAD")?);
        assert!(!reviewed_policy_only_between(&target, "HEAD^", "HEAD")?);

        let reviewed = target.join(REVIEWED_POLICY_PATH);
        fs::write(&reviewed, "version: 1\nstrategies: []\n")?;
        let changes = configuration_changes(&target)?;
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].path, REVIEWED_POLICY_PATH);
        assert_eq!(changes[0].status, "??");
        git(&["add", "."])?;
        assert_eq!(configuration_changes(&target)?[0].status, "A ");
        git(&["commit", "-qm", "reviewed automatic strategies"])?;
        assert!(configuration_changes(&target)?.is_empty());
        assert!(configuration_only_between(&target, "HEAD^", "HEAD")?);
        assert!(reviewed_policy_only_between(&target, "HEAD^", "HEAD")?);

        fs::write(
            root.join(REVIEWED_POLICY_PATH),
            "version: 1\nstrategies: []\n",
        )?;
        git(&["add", "."])?;
        git(&["commit", "-qm", "unrelated review audit"])?;
        assert!(!configuration_only_between(&target, "HEAD^", "HEAD")?);
        assert!(!reviewed_policy_only_between(&target, "HEAD^", "HEAD")?);

        fs::write(&other_policy, "# changed outside Target\n")?;
        git(&["commit", "-qam", "change in the rest of the checkout"])?;
        assert!(!configuration_only_between(&target, "HEAD^", "HEAD")?);

        fs::remove_file(&reviewed)?;
        fs::create_dir(&reviewed)?;
        fs::write(reviewed.join("source.rs"), "pub fn new_code() {}\n")?;
        git(&["add", "."])?;
        git(&["commit", "-qm", "replace the audit file with code"])?;
        assert!(!reviewed_policy_only_between(&target, "HEAD^", "HEAD")?);

        fs::write(target.join("Cargo.lock"), "version = 4\n")?;
        git(&["add", "nested/Cargo.lock"])?;
        git(&["commit", "-qm", "refresh the Target lockfile"])?;
        assert!(cargo_lock_repair_between(&target, "HEAD^", "HEAD")?);
        assert!(!cargo_lock_repair_between(&target, "HEAD", "HEAD^")?);
        fs::write(root.join("Cargo.lock"), "version = 4\n")?;
        git(&["add", "Cargo.lock"])?;
        git(&["commit", "-qm", "change a sibling build"])?;
        assert!(!cargo_lock_repair_between(&target, "HEAD~2", "HEAD")?);
        fs::remove_file(target.join("Cargo.lock"))?;
        git(&["commit", "-qam", "remove the Target lockfile"])?;
        assert!(!cargo_lock_repair_between(&target, "HEAD^", "HEAD")?);
        Ok(())
    }
}
