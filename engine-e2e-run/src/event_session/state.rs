//! Durable attempt selection and read-only status for a Source event recording.

use std::{
    collections::BTreeMap,
    fs::{self, File, TryLockError},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use traffic_engine_e2e_contract::{
    E2eEventSessionApiProgress, E2eEventSessionCaseProgress, E2eEventSessionCounts,
    E2eEventSessionIdentity, E2eEventSessionPhase, E2eEventSessionSequenceProgress,
    E2eEventSessionStatusProgress,
};
use traffic_engine_evidence::session::{InputPage, InputSelection, SessionApiCounts};
use traffic_recording_store::session::ownership::{FROZEN_FILE, OwnershipOverrides};
use uuid::Uuid;

use super::{
    E2eEventSessionProgress, E2eEventSessionResult, E2eEventSessionState, E2eEventSessionStatus,
    run_config, store,
};

const LATEST_ATTEMPT: &str = "current-attempt.json";
const ATTEMPT_LOCK: &str = "attempt.lock";
const INITIAL_RESULT: &str = "event-attempt.json";
const FINAL_RESULT: &str = "event-result.json";
const API_COUNTS: &str = "event-api-counts.json";
pub(super) const PROGRESS: &str = "event-progress.json";

// A single pointer publishes both the new attempt and its previous baseline.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum LatestAttempt {
    Registered {
        id: Uuid,
        #[serde(flatten)]
        baseline: AttemptBaseline,
    },
    Legacy(Uuid),
}

impl LatestAttempt {
    fn attempts(&self) -> Option<u64> {
        match self {
            Self::Registered { baseline, .. } => baseline.attempts,
            Self::Legacy(_) => None,
        }
    }

    fn into_parts(self) -> (Uuid, AttemptBaseline) {
        match self {
            Self::Registered { id, baseline } => (id, baseline),
            Self::Legacy(id) => (id, AttemptBaseline::default()),
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct AttemptBaseline {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attempts: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_events: Option<E2eEventSessionSequenceProgress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_attempt: Option<E2eEventSessionIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_replay_attempt: Option<E2eEventSessionIdentity>,
}

#[derive(Serialize, Deserialize)]
struct ProgressSnapshot<E = E2eEventSessionProgress> {
    #[serde(flatten)]
    events: E,
    #[serde(default)]
    phase: E2eEventSessionPhase,
    #[serde(default)]
    apis: E2eEventSessionApiProgress,
    #[serde(default)]
    cases: E2eEventSessionCaseProgress,
}

#[derive(Deserialize)]
struct LegacyAttemptEngine {
    engine_fingerprint: Option<String>,
    run_key: String,
    case_source: PathBuf,
}

pub(super) struct ReplayLock(pub(super) File);

impl Drop for ReplayLock {
    fn drop(&mut self) {
        // A child between fork and exec can still hold a copy of the file
        // descriptor. Unlock the shared file description before closing ours.
        let _ = self.0.unlock();
    }
}

pub(super) fn attempts_root(run_root: &Path, recording_root: &Path) -> PathBuf {
    let digest = Sha256::digest(recording_root.as_os_str().as_encoded_bytes());
    run_root.join("event-sessions").join(format!("{digest:x}"))
}

pub(super) fn begin(
    attempts: &Path,
    attempt_id: Uuid,
    initial: &E2eEventSessionResult,
) -> Result<ReplayLock> {
    let latest_path = attempts.join(LATEST_ATTEMPT);
    let baseline = match read_optional::<LatestAttempt>(&latest_path)? {
        Some(latest) => {
            let count = latest
                .attempts()
                .map(|count| {
                    count
                        .checked_add(1)
                        .context("Replay attempt count overflow")
                })
                .transpose()?;
            AttemptBaseline {
                attempts: count,
                ..previous_baseline(attempts, latest, initial)?
            }
        }
        None => AttemptBaseline {
            attempts: Some(1),
            ..Default::default()
        },
    };
    let directory = attempts.join(attempt_id.simple().to_string());
    let lock = File::options()
        .write(true)
        .create_new(true)
        .open(directory.join(ATTEMPT_LOCK))?;
    lock.lock()?;
    let lock = ReplayLock(lock);
    store::write_json(&directory.join(INITIAL_RESULT), initial)?;
    publish_progress(initial)?;
    store::write_json(
        &latest_path,
        &LatestAttempt::Registered {
            id: attempt_id,
            baseline,
        },
    )?;
    Ok(lock)
}

fn previous_baseline(
    attempts: &Path,
    latest: LatestAttempt,
    initial: &E2eEventSessionResult,
) -> Result<AttemptBaseline> {
    let (id, baseline) = latest.into_parts();
    let directory = attempts.join(id.simple().to_string());
    if let Some(result) = read_optional::<E2eEventSessionResult>(&directory.join(FINAL_RESULT))? {
        let previous_attempt = (result.attempt_id == id.simple().to_string()
            && result.run_key == initial.run_key
            && result.recording_root == initial.recording_root)
            .then(|| result.identity());
        let previous_replay_attempt =
            if previous_attempt.is_some() && result.failed_before_playback() {
                baseline
                    .previous_replay_attempt
                    .or(baseline.previous_attempt)
            } else {
                None
            };
        return Ok(AttemptBaseline {
            attempts: None,
            previous_events: Some(E2eEventSessionSequenceProgress {
                last_sequence: result.events.last_sequence,
                complete: result.events.complete,
            }),
            previous_attempt,
            previous_replay_attempt,
        });
    }
    Ok(AttemptBaseline {
        previous_events: read_optional(&directory.join(PROGRESS))?,
        ..Default::default()
    })
}

pub(super) fn finish(directory: &Path, result: &E2eEventSessionResult) -> Result<()> {
    publish_progress(result)?;
    store::write_json(&directory.join(FINAL_RESULT), result)
}

pub(super) fn publish_api_counts(
    directory: &Path,
    counts: &BTreeMap<String, SessionApiCounts>,
) -> Result<()> {
    store::write_json(&directory.join(API_COUNTS), counts)
}

pub fn event_session_api_counts(
    result: &E2eEventSessionResult,
) -> Result<Option<BTreeMap<String, SessionApiCounts>>> {
    let path = result.progress.with_file_name(API_COUNTS);
    read_optional(&path)
}

pub(super) fn publish_progress(result: &E2eEventSessionResult) -> Result<()> {
    store::write_json(
        &result.progress,
        &ProgressSnapshot {
            events: &result.events,
            phase: result.phase,
            apis: result.apis,
            cases: result.cases,
        },
    )
}

pub fn status_e2e_event_session(
    target_root: &Path,
    recording_root: &Path,
    run_key: Option<&str>,
    attempt_id: Option<Uuid>,
) -> Result<E2eEventSessionStatus> {
    inspect_status(target_root, recording_root, run_key, attempt_id).map(|(status, _)| status)
}

/// Resolve a report kept within the selected registered Replay attempt.
pub fn event_session_report(
    target_root: &Path,
    recording_root: &Path,
    run_key: &str,
    attempt_id: Uuid,
) -> Result<PathBuf> {
    let (report, scope) = registered_report(target_root, recording_root, run_key, attempt_id)?;
    let resolved = report
        .canonicalize()
        .with_context(|| format!("Replay attempt {attempt_id} has no readable Target report"))?;
    ensure!(
        resolved.starts_with(scope),
        "Target report is outside the registered Replay attempt"
    );
    Ok(resolved)
}

/// Use only the plan frozen under this attempt. A preparation failure may
/// leave the plan available without a final Target report.
pub fn event_session_inputs(
    target_root: &Path,
    recording_root: &Path,
    attempt: Option<(&str, Uuid)>,
    selection: &InputSelection,
    cursor: Option<&str>,
    limit: u16,
) -> Result<InputPage> {
    let plan = if let Some((run_key, id)) = attempt {
        let (report, scope) = registered_report(target_root, recording_root, run_key, id)?;
        let frozen = report.with_file_name(FROZEN_FILE);
        match frozen.canonicalize() {
            Ok(path) => {
                ensure!(
                    path.starts_with(scope),
                    "frozen plan is outside the registered Replay attempt"
                );
                OwnershipOverrides::read_at(&path)?
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(err.into()),
        }
    } else {
        None
    };
    InputPage::read(
        recording_root,
        plan.as_ref(),
        attempt.map(|(_, id)| id),
        selection,
        cursor,
        limit,
    )
}

fn registered_report(
    target_root: &Path,
    recording_root: &Path,
    run_key: &str,
    attempt_id: Uuid,
) -> Result<(PathBuf, PathBuf)> {
    let (status, attempts) =
        inspect_status(target_root, recording_root, Some(run_key), Some(attempt_id))?;
    let attempt = status
        .attempt
        .context("registered Replay attempt is missing")?;
    let directory = attempts.join(&attempt.attempt_id);
    ensure!(
        attempt.report.starts_with(&directory),
        "Target report is outside the registered Replay attempt"
    );
    let scope = attempts.parent().context("missing Replay attempt scope")?;
    Ok((
        attempt.report,
        scope.canonicalize()?.join(directory.strip_prefix(scope)?),
    ))
}

fn inspect_status(
    target_root: &Path,
    recording_root: &Path,
    run_key: Option<&str>,
    attempt_id: Option<Uuid>,
) -> Result<(E2eEventSessionStatus, PathBuf)> {
    let target_root = fs::canonicalize(target_root).context("resolve Target root")?;
    let recording_root = fs::canonicalize(recording_root).context("resolve Source recording")?;
    let run_key = run_config::select_run_key(&recording_root, run_key)?;
    let run_root = crate::internal_runtime::root(&target_root).join(&run_key);
    let attempts = attempts_root(&run_root, &recording_root);
    let latest = read_optional::<LatestAttempt>(&attempts.join(LATEST_ATTEMPT))?;
    let attempt_count = latest.as_ref().and_then(LatestAttempt::attempts);
    let selected = match attempt_id {
        Some(id) => Some((id, AttemptBaseline::default())),
        None => latest.map(LatestAttempt::into_parts),
    };
    let Some((id, baseline)) = selected else {
        return Ok((
            E2eEventSessionStatus {
                attempts: attempt_count,
                state: E2eEventSessionState::NotStarted,
                progress: None,
                attempt: None,
                previous_events: None,
                previous_attempt: None,
                previous_replay_attempt: None,
            },
            attempts,
        ));
    };
    let attempt_id = id.simple().to_string();
    let directory = attempts.join(&attempt_id);
    let lock = File::open(directory.join(ATTEMPT_LOCK))
        .with_context(|| format!("unknown attempt {id} for this Source recording and run key"))?;
    let running = match lock.try_lock_shared() {
        Ok(()) => false,
        Err(TryLockError::WouldBlock) => true,
        Err(TryLockError::Error(error)) => return Err(error).context("inspect event attempt lock"),
    };
    // A terminal result takes precedence even while the writer is releasing its lock.
    let terminal = read_optional::<E2eEventSessionResult>(&directory.join(FINAL_RESULT))?;
    let (state, mut attempt) = if let Some(result) = terminal {
        let state = if result.passed {
            E2eEventSessionState::Passed
        } else {
            E2eEventSessionState::Failed
        };
        (state, result)
    } else {
        let mut snapshot: E2eEventSessionResult = read_required(&directory.join(INITIAL_RESULT))?;
        let progress: ProgressSnapshot = read_required(&directory.join(PROGRESS))?;
        snapshot.events = progress.events;
        snapshot.phase = progress.phase;
        snapshot.apis = progress.apis;
        snapshot.cases = progress.cases;
        let state = if running {
            E2eEventSessionState::Running
        } else {
            E2eEventSessionState::Interrupted
        };
        (state, snapshot)
    };
    ensure!(
        attempt.attempt_id == attempt_id
            && attempt.run_key == run_key
            && attempt.recording_root == recording_root,
        "event attempt identity does not match the selected Source recording"
    );
    // Resolve evidence relative to the selected registry entry, even when a
    // terminal snapshot was copied from a staging directory.
    attempt.progress = directory.join(PROGRESS);
    if attempt.engine_revision.is_none() {
        attempt.engine_revision = legacy_engine_revision(&directory, &attempt);
    }
    Ok((
        E2eEventSessionStatus {
            attempts: attempt_count,
            state,
            progress: Some(E2eEventSessionStatusProgress {
                phase: attempt.phase,
                events: E2eEventSessionCounts {
                    matched: attempt.events.matched,
                    total: attempt.events.total,
                },
                apis: attempt.apis,
                cases: attempt.cases,
            }),
            attempt: Some(attempt),
            previous_events: baseline.previous_events,
            previous_attempt: baseline.previous_attempt,
            previous_replay_attempt: baseline.previous_replay_attempt,
        },
        attempts,
    ))
}

fn legacy_engine_revision(directory: &Path, attempt: &E2eEventSessionResult) -> Option<String> {
    let saved: LegacyAttemptEngine =
        store::read_yaml(&directory.join(".active/state.yaml")).ok()?;
    if saved.run_key == attempt.run_key && saved.case_source == attempt.recording_root {
        saved.engine_fingerprint
    } else {
        None
    }
}

fn read_required<T: DeserializeOwned>(path: &Path) -> Result<T> {
    read_optional(path)?.with_context(|| format!("missing event attempt state {}", path.display()))
}

fn read_optional<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .with_context(|| format!("parse event attempt state {}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("read event attempt state {}", path.display()))
        }
    }
}

#[cfg(test)]
mod tests;
