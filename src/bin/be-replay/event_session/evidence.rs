//! Resolve a report directory inside the managed Replay attempt that produced it.
use std::{
    io,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use traffic_e2e::E2eEventSessionResult;

pub(super) fn registered_reports(
    root: &Path,
    attempt: &E2eEventSessionResult,
) -> Result<Option<PathBuf>> {
    let parent = attempt
        .report
        .parent()
        .context("missing Replay evidence directory")?;
    let resolved = match parent.canonicalize() {
        Ok(resolved) => resolved,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("resolve Replay evidence directory"),
    };
    let attempt_directory = attempt
        .progress
        .parent()
        .context("missing registered Replay attempt directory")?;
    let expected = traffic_e2e::internal_runtime::root(root);
    let relative = attempt_directory
        .strip_prefix(&expected)
        .context("policy inference evidence is outside its registered Replay attempt")?;
    ensure!(
        attempt_directory.file_name().and_then(|name| name.to_str()) == Some(&attempt.attempt_id)
            && resolved.starts_with(expected.canonicalize()?.join(relative)),
        "policy inference evidence is outside its registered Replay attempt"
    );
    Ok(Some(resolved))
}
