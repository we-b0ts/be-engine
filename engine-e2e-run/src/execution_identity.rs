//! Runtime validation binds project inputs to the installed policy and actual engine.
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use traffic_engine_config::project::identity;
pub use traffic_engine_config::project::identity::{
    ConfigurationChange, REVIEWED_POLICY_PATH, RepositoryStatusStamp, cargo_lock_repair_between,
    code_fingerprint, configuration_changes, configuration_only_between,
    delivery_records_only_between, id, matches_revision, only_session_dispatch_changed,
    policy_file, project_config_revision, repository_fingerprint, repository_status_stamp,
    review_fingerprint, reviewed_policy_only_between, session_dispatch_changed,
    source_image_revision, source_runtime_inputs_revision, startup_inputs_fingerprint,
    with_repository_cache,
};

pub use crate::event_session::ownership::{RecordingCorrection, recording_correction};

/// Managed Session timer anchors are local to one sealed recording.
pub fn session_timer_plan_fingerprint(
    target_root: &Path,
    recording_id: &str,
) -> Result<Option<String>> {
    Ok(crate::replay_timer::read_plan(target_root, recording_id)?
        .as_deref()
        .map(crate::replay_timer::fingerprint))
}

/// Files that determine the configured timer input of this Source recording.
pub fn session_timer_plan_paths(target_root: &Path, recording_id: &str) -> Result<[PathBuf; 3]> {
    crate::replay_timer::configuration_paths(target_root, recording_id)
}

pub fn replay_identity(target_root: &Path) -> Result<String> {
    identity::replay_identity_with_policy(target_root, |source| {
        Ok(crate::policy::parse_and_compile_policy(source)?
            .fingerprints
            .runtime)
    })
}

pub fn fresh_replay_identity(root: &Path) -> Result<String> {
    identity::with_fresh_repository_cache(|| replay_identity(root))
}

pub fn traffic_e2e_revision() -> Result<String> {
    identity::engine_revision(&crate::engine_binary::executable()?)
}

pub fn source_traffic_policy_revision(target_root: &Path) -> Result<String> {
    let path = policy_file(target_root)?;
    let source = fs::read_to_string(&path)
        .with_context(|| format!("failed to read traffic policy {}", path.display()))?;
    Ok(crate::policy::parse_and_compile_policy(&source)?
        .fingerprints
        .capture)
}

#[cfg(test)]
mod tests;
