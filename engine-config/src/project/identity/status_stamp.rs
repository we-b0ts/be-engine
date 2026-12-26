//! Detect changes to a checkout whose Replay admission was already evaluated.

use std::{fs, io::ErrorKind, os::unix::fs::MetadataExt, path::Path};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use super::{Fnv1a, REVIEWED_POLICY_PATH, RUNTIME_PROGRESS_PATHSPECS, git_bytes};

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct RepositoryStatusStamp(String);

/// Check a previously evaluated status decision without opening Target source
/// files. This stamp cannot establish execution identity for a Replay.
pub fn repository_status_stamp(root: &Path) -> Result<Option<RepositoryStatusStamp>> {
    let mut hash = Fnv1a::default();
    hash.update(&git_bytes(root, &["config", "--null", "--list"])?);
    for directory in crate::project::delivery::resolve_managed_directories(root)? {
        hash.update(directory.root.as_os_str().as_encoded_bytes());
        hash.update(&[0]);
        if !stamp_directory(&directory.root, &mut hash)? {
            return Ok(None);
        }
    }
    // These inputs live outside the ordinary managed source file set or have
    // different semantics from their Git blobs.
    for path in [
        REVIEWED_POLICY_PATH,
        crate::project::session_inputs::DISPATCH,
    ] {
        if !stamp_file(&root.join(path), &mut hash, true)? {
            return Ok(None);
        }
    }
    hash.update(super::startup_inputs_fingerprint(root)?.as_bytes());
    Ok(Some(RepositoryStatusStamp(hash.finish())))
}

fn stamp_directory(root: &Path, hash: &mut Fnv1a) -> Result<bool> {
    // Include index entries and flags so staging or changing the Git view
    // invalidates the decision even when the working files do not move.
    let mut args = vec![
        "ls-files",
        "--stage",
        "-v",
        "--cached",
        "--others",
        "--exclude-standard",
        "-z",
        "--",
        ".",
        crate::internal_runtime::LOCAL_GIT_PATHSPEC,
    ];
    args.extend_from_slice(RUNTIME_PROGRESS_PATHSPECS);
    let entries = git_bytes(root, &args)?;
    hash.update(&entries);
    hash.update(&[0]);
    for entry in entries
        .split(|&byte| byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let path = if let Some(untracked) = entry.strip_prefix(b"? ") {
            untracked
        } else {
            let (index, path) = entry.split_at(
                entry
                    .iter()
                    .position(|&byte| byte == b'\t')
                    .context("missing Git index path")?,
            );
            if index.get(2..8) == Some(b"160000") {
                return Ok(false);
            }
            &path[1..]
        };
        let relative = std::str::from_utf8(path).context("repository path is not UTF-8")?;
        if !stamp_file(&root.join(relative), hash, false)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn stamp_file(path: &Path, hash: &mut Fnv1a, follow_links: bool) -> Result<bool> {
    let metadata = if follow_links {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    };
    let metadata = match metadata {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            hash.update(&[0]);
            return Ok(true);
        }
        Err(error) => return Err(error).with_context(|| format!("inspect {}", path.display())),
    };
    if !metadata.is_file() && !metadata.file_type().is_symlink() {
        return Ok(false);
    }
    hash.update(&[1]);
    for value in [
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        u64::from(metadata.mode()),
        metadata.mtime() as u64,
        metadata.mtime_nsec() as u64,
        metadata.ctime() as u64,
        metadata.ctime_nsec() as u64,
    ] {
        hash.update(&value.to_le_bytes());
    }
    Ok(true)
}
