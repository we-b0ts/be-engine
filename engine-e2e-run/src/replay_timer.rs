//! Freeze the managed Replay timer plan and isolate its Target-only socket.
pub(crate) mod recording_plan;

use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

use crate::event_session::E2eEventSessionTimerPlan;

const PLAN_ENV: &str = "TRAFFIC_E2E_REPLAY_TIMER_PLAN";
use traffic_engine_config::project::session_inputs::TIMER_POLICY as POLICY_PATH;
const MAX_PLAN_BYTES: usize = 1_048_576;
const PRIVATE_DIR_MODE: u32 = 0o700;
const PRIVATE_FILE_MODE: u32 = 0o600;
// A Unix socket needs write permission to connect. Only the owning host user
// can traverse the parent directory. Docker mounts the socket inode alone.
const MOUNTED_SOCKET_MODE: u32 = 0o622;

pub(crate) const TARGET_SOCKET: &str = "/traffic-e2e/replay/timer.sock";
pub(crate) const TARGET_SOCKET_ENV: &str = "BRZ_REPLAY_TIMER_SOCKET";

pub(crate) fn read_plan(root: &Path, recording_id: &str) -> Result<Option<Vec<u8>>> {
    recording_plan::check_id(recording_id)?;
    let explicit = resolve_plan(root, recording_id, std::env::var_os(PLAN_ENV).as_deref())?;
    let plan = recording_plan::with_corrections(root, recording_id, explicit)?;
    let path = root.join(POLICY_PATH);
    if !path.try_exists()? {
        return Ok(plan);
    }
    let policy = serde_yaml::from_slice::<serde_json::Value>(&read_plan_file(&path)?)
        .with_context(|| format!("decode {}", path.display()))?;
    let mut combined = match plan {
        Some(bytes) => serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&bytes)
            .context("decode recording timer plan")?,
        None => serde_json::Map::new(),
    };
    ensure!(
        combined.insert("reviewed_policy".into(), policy).is_none(),
        "recording timer plan duplicates the project's reviewed timer policy"
    );
    Ok(Some(serde_json::to_vec(&combined)?))
}

fn resolve_plan(
    root: &Path,
    recording_id: &str,
    explicit: Option<&OsStr>,
) -> Result<Option<Vec<u8>>> {
    if explicit.is_none() && Path::new(recording_id).file_name() != Some(OsStr::new(recording_id)) {
        return Ok(None);
    }
    let path = configured_plan_path(root, recording_id, explicit)?;
    if explicit.is_none() && !path.try_exists()? {
        return Ok(None);
    }
    read_plan_file(&path)
        .with_context(|| format!("read Replay timer plan {}", path.display()))
        .map(Some)
}

pub(crate) fn configuration_paths(root: &Path, recording_id: &str) -> Result<[PathBuf; 3]> {
    recording_plan::check_id(recording_id)?;
    Ok([
        configured_plan_path(root, recording_id, std::env::var_os(PLAN_ENV).as_deref())?,
        recording_plan::correction_path(root, recording_id)?,
        root.join(POLICY_PATH),
    ])
}

fn configured_plan_path(
    root: &Path,
    recording_id: &str,
    explicit: Option<&OsStr>,
) -> Result<PathBuf> {
    if let Some(path) = explicit {
        ensure!(!path.is_empty(), "{PLAN_ENV} is empty");
        return Ok(root.join(path));
    }
    Ok(root
        .join(".traffic-e2e/local")
        .join(format!("timer-plan-{recording_id}.json")))
}

pub(crate) fn fingerprint(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

pub(crate) fn select_frozen_plan(
    configured_fingerprint: &Option<String>,
    current: Vec<u8>,
    pinned: Option<E2eEventSessionTimerPlan>,
) -> Result<Vec<u8>> {
    let Some(pinned) = pinned else {
        return Ok(current);
    };
    ensure!(
        &pinned.configured_fingerprint == configured_fingerprint,
        "configured timer plan changed after the diagnostic Replay"
    );
    ensure!(
        pinned.frozen.len() <= recording_plan::MAX_BYTES,
        "frozen diagnostic timer plan is too large"
    );
    Ok(pinned.frozen)
}

fn read_plan_file(path: &Path) -> Result<Vec<u8>> {
    read_bounded(path, MAX_PLAN_BYTES)
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        fs::metadata(path)?.is_file(),
        "Replay timer plan must be a file"
    );
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "Replay timer plan is too large");
    Ok(bytes)
}

pub(crate) struct ManagedTimer {
    directory: PathBuf,
    plan: Option<PathBuf>,
    socket: PathBuf,
}

impl ManagedTimer {
    pub(crate) fn stage(plan: Option<&[u8]>) -> Result<Self> {
        let directory =
            Path::new("/tmp").join(format!("trp-timer-{}", uuid::Uuid::new_v4().simple()));
        DirBuilder::new()
            .mode(PRIVATE_DIR_MODE)
            .create(&directory)
            .context("create private Replay timer directory")?;
        let staged = Self {
            plan: plan.map(|_| directory.join("plan.json")),
            socket: directory.join("timer.sock"),
            directory,
        };
        if let (Some(path), Some(bytes)) = (&staged.plan, plan) {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(PRIVATE_FILE_MODE)
                .open(path)
                .context("create frozen Replay timer plan")?
                .write_all(bytes)
                .context("write frozen Replay timer plan")?;
        }
        Ok(staged)
    }

    pub(crate) fn replay_args(&self) -> Vec<&OsStr> {
        let mut args = vec![OsStr::new("--timer-socket"), self.socket.as_os_str()];
        if let Some(plan) = &self.plan {
            args.extend([OsStr::new("--timer-plan"), plan.as_os_str()]);
        }
        args
    }

    pub(crate) fn scheduler_socket(&self) -> PathBuf {
        self.directory.join("scheduler.sock")
    }

    pub(crate) fn socket_for_target(&self) -> Result<&Path> {
        let directory = fs::symlink_metadata(&self.directory)
            .context("inspect private Replay timer directory before Target launch")?;
        let socket = fs::symlink_metadata(&self.socket)
            .context("inspect bound Replay timer socket before Target launch")?;
        ensure!(
            directory.is_dir()
                && directory.mode() & 0o777 == PRIVATE_DIR_MODE
                && socket.file_type().is_socket()
                && socket.uid() == directory.uid()
                && matches!(
                    socket.mode() & 0o777,
                    PRIVATE_FILE_MODE | MOUNTED_SOCKET_MODE
                ),
            "Replay timer socket is outside its private launch scope"
        );
        fs::set_permissions(&self.socket, Permissions::from_mode(MOUNTED_SOCKET_MODE))
            .context("allow the Target user to connect to its Replay timer mount")?;
        Ok(&self.socket)
    }
}

impl Drop for ManagedTimer {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.directory)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %self.directory.display(), %error, "remove Replay timer directory");
        }
    }
}

#[cfg(test)]
mod tests;
