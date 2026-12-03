//! Bind a managed Replay to the verified engine executable for its entire launch.
#[cfg(target_os = "linux")]
use std::{fs::File, os::fd::AsRawFd};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, ensure};

use super::{companion_engine_path, installed_executable_path};

pub struct PinnedReplayCompanion {
    #[cfg(target_os = "linux")]
    _file: File,
    executable: PathBuf,
}

impl PinnedReplayCompanion {
    pub fn load(expected_revision: &str) -> Result<Option<Self>> {
        // Explicit development overrides and standalone execution have their own launcher.
        if std::env::var_os("TRAFFIC_E2E_TRAFFIC_REPLAY").is_some() {
            return Ok(None);
        }
        #[cfg(any(test, feature = "test-support"))]
        if super::recorded_test_engine()?.is_some() {
            return Ok(None);
        }
        let current = std::env::current_exe().context("locate the Replay executable")?;
        companion_engine_path(&installed_executable_path(&current))
            .map(|path| Self::open(&path, expected_revision))
            .transpose()
    }

    fn open(path: &Path, expected_revision: &str) -> Result<Self> {
        #[cfg(target_os = "linux")]
        let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
        #[cfg(target_os = "linux")]
        let executable = PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            file.as_raw_fd()
        ));
        #[cfg(not(target_os = "linux"))]
        let executable = path.to_owned();
        let output = Command::new(&executable)
            .arg("--version")
            .output()
            .with_context(|| format!("read the version of {}", path.display()))?;
        let actual = version_revision(std::str::from_utf8(&output.stdout)?);
        ensure!(
            output.status.success()
                && actual.is_some()
                && actual == expected_revision.strip_prefix("engine-revision-v1:"),
            "{} has revision {}; expected {expected_revision}",
            path.display(),
            actual.unwrap_or("unavailable")
        );
        Ok(Self {
            #[cfg(target_os = "linux")]
            _file: file,
            executable,
        })
    }

    pub fn executable(&self) -> &Path {
        &self.executable
    }
}

fn version_revision(version: &str) -> Option<&str> {
    let (_, build) = version.split_once(" (revision ")?;
    let (revision, _) = build.split_once(';')?;
    Some(revision.trim_end_matches("-dirty"))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn verifies_the_companion_and_keeps_that_inode_across_an_upgrade() -> Result<()> {
        let root = tempfile::tempdir()?;
        let engine = root.path().join("traffic-e2e");
        let replacement = root.path().join("replacement");
        for (path, revision) in [(&engine, "before"), (&replacement, "after")] {
            fs::write(
                path,
                format!(
                    "#!/bin/sh\necho 'traffic-e2e 0.1.0 (revision {revision}; target-runtime local)'\n"
                ),
            )?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
        let pinned = PinnedReplayCompanion::open(&engine, "engine-revision-v1:before")?;
        fs::rename(replacement, &engine)?;

        assert!(PinnedReplayCompanion::open(&engine, "engine-revision-v1:before").is_err());
        let output = Command::new(pinned.executable())
            .arg("--version")
            .output()?;
        assert!(output.status.success());
        assert_eq!(
            version_revision(std::str::from_utf8(&output.stdout)?),
            Some("before")
        );
        Ok(())
    }
}
