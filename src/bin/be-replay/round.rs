//! Source regression rounds and the active recording for a Target branch.
mod action_checkpoint;
mod git;
mod inspection;
#[cfg(test)]
mod tests;
mod worktrees;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{BufWriter, ErrorKind, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use traffic_e2e::{
    E2eEventSessionResult, E2eEventSessionState, build_info,
    config::project::config::{PROJECT_CONFIG_FILE, load_project_config},
    dependency::observation::MANIFEST_FILE,
    dependency_index::recording,
    execution_identity, internal_runtime, policy_evidence,
    repository::{LOCAL_ARTIFACTS_ROOT, TRAFFIC_E2E_ROOT},
    session::RecordedApi,
    status_e2e_event_session,
};
use uuid::Uuid;

use super::handoff::{ApiBacklog, Workflow};
pub(crate) use action_checkpoint::{SnapshotStamp, StatusDecisions};
pub(super) use inspection::{RoundInspectionCache, RoundLocation};

#[derive(Debug)]
pub(super) struct Repository {
    pub root: PathBuf,
    pub branch: Option<String>,
    pub pr_base: String,
    pub quality_check: String,
    pub head: String,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum EngineRetryBlocker {
    MissingAttemptIdentity,
    CurrentEngine,
    EngineAlreadyTried,
    RegisteredCandidate,
    TargetRevisionChanged,
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct Round {
    pub branch: String,
    pub pr_base: String,
    pub base_commit: String,
    pub recording_id: String,
    pub recording_identity: String,
    pub run_key: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    attempted_engines: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    api_inventory: Option<ApiInventoryState>,
    #[serde(skip)]
    pub api_backlog: ApiBacklog,
    pub workflow: Workflow,
}

#[derive(Debug, Deserialize, Serialize)]
struct ApiInventoryState {
    target_commit: String,
    ungrouped: usize,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(from = "StoredBranchRounds")]
struct BranchRounds {
    #[serde(flatten)]
    active: Round,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    inactive: BTreeMap<String, Round>,
    api_backlog: Option<ApiBacklog>,
}

// Read the existing top-level fields directly. Serde flatten would buffer the
// active round's workflow in a generic representation before decoding it.
#[derive(Deserialize)]
struct StoredBranchRounds<W = Workflow, I = Round, A = ApiBacklog> {
    branch: String,
    pr_base: String,
    base_commit: String,
    recording_id: String,
    recording_identity: String,
    run_key: String,
    #[serde(default)]
    attempted_engines: BTreeSet<String>,
    #[serde(default)]
    api_inventory: Option<ApiInventoryState>,
    workflow: W,
    #[serde(default = "BTreeMap::new")]
    inactive: BTreeMap<String, I>,
    #[serde(default = "Option::default")]
    api_backlog: Option<A>,
}

impl<W, I, A> StoredBranchRounds<W, I, A> {
    fn into_parts(
        self,
        workflow: impl FnOnce(W) -> Workflow,
    ) -> (Round, BTreeMap<String, I>, Option<A>) {
        (
            Round {
                branch: self.branch,
                pr_base: self.pr_base,
                base_commit: self.base_commit,
                recording_id: self.recording_id,
                recording_identity: self.recording_identity,
                run_key: self.run_key,
                attempted_engines: self.attempted_engines,
                api_inventory: self.api_inventory,
                api_backlog: ApiBacklog::default(),
                workflow: workflow(self.workflow),
            },
            self.inactive,
            self.api_backlog,
        )
    }
}

impl From<StoredBranchRounds> for BranchRounds {
    fn from(stored: StoredBranchRounds) -> Self {
        let (active, inactive, api_backlog) = stored.into_parts(|workflow| workflow);
        Self {
            active,
            inactive,
            api_backlog,
        }
    }
}

impl BranchRounds {
    fn take_api_backlog(&mut self) -> ApiBacklog {
        self.api_backlog.take().unwrap_or_else(|| {
            let mut backlog = ApiBacklog::default();
            for round in std::iter::once(&self.active).chain(self.inactive.values()) {
                round.workflow.restore_api_backlog(&mut backlog);
            }
            backlog
        })
    }

    fn into_active(mut self) -> Round {
        self.active.api_backlog = self.take_api_backlog();
        self.active
    }
}

#[derive(Debug)]
pub(super) struct Recording {
    pub id: String,
    pub root: PathBuf,
    pub identity: String,
}

pub(super) struct RoundLock {
    file: File,
    repository: PathBuf,
}

impl Drop for RoundLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl Repository {
    pub fn load(root: &Path) -> Result<Self> {
        let root = fs::canonicalize(root).context("resolve Target repository")?;
        let config = load_project_config(
            &root,
            &root.join(TRAFFIC_E2E_ROOT).join(PROJECT_CONFIG_FILE),
        )?;
        let (branch, head) = git::checkout(&root)?;
        Ok(Self {
            root,
            branch,
            pr_base: config.project.delivery.pr_base,
            quality_check: config.project.delivery.quality_check,
            head,
        })
    }

    pub fn on_base(&self) -> bool {
        self.branch.as_deref() == Some(&self.pr_base)
    }

    pub fn read_round(&self) -> Result<Option<Round>> {
        Ok(self.branch_rounds()?.map(BranchRounds::into_active))
    }

    fn round_snapshot_path(&self) -> Option<PathBuf> {
        self.branch
            .as_deref()
            .filter(|_| !self.on_base())
            .map(|branch| self.round_path(branch))
    }

    fn branch_rounds(&self) -> Result<Option<BranchRounds>> {
        let Some(path) = self.round_snapshot_path() else {
            return Ok(None);
        };
        let Some(rounds) = read_rounds(&path)? else {
            return Ok(None);
        };
        let matches_branch = |round: &Round| self.matches_branch(&round.branch, &round.pr_base);
        ensure!(
            matches_branch(&rounds.active)
                && rounds
                    .inactive
                    .iter()
                    .all(|(id, round)| id == &round.recording_id
                        && id != &rounds.active.recording_id
                        && matches_branch(round)),
            "stored round does not match the current branch and configured pr_base"
        );
        Ok(Some(rounds))
    }

    fn matches_branch(&self, branch: &str, pr_base: &str) -> bool {
        self.branch.as_deref() == Some(branch) && self.pr_base == pr_base
    }

    #[cfg(test)]
    pub fn lock(&self) -> Result<RoundLock> {
        self.lock_file("replay-round.lock", false)
    }

    pub fn lock_round_for_update(&self) -> Result<RoundLock> {
        self.lock_file("replay-round.lock", true)
    }

    pub fn lock_replay(&self) -> Result<RoundLock> {
        self.lock_file("replay-run.lock", false)
    }

    fn lock_file(&self, name: &str, wait: bool) -> Result<RoundLock> {
        let root = internal_runtime::root(&self.root);
        git::require_ignored(&self.root, &root)?;
        fs::create_dir_all(&root)?;
        let file = open_lock(&root.join(name))?;
        if wait {
            file.lock().context("lock Target round for publication")?;
        } else {
            file.try_lock()
                .context("another be-replay operation is active for this Target")?;
        }
        let lock = RoundLock {
            file,
            repository: self.root.clone(),
        };
        self.check_checkout(&lock)?;
        Ok(lock)
    }

    pub fn check_checkout(&self, lock: &RoundLock) -> Result<()> {
        ensure!(
            lock.repository == self.root,
            "round lock belongs to another Target"
        );
        let (branch, head) = git::checkout(&self.root)?;
        ensure!(
            branch == self.branch && head == self.head,
            "Target checkout changed during be-replay operation; inspect status again"
        );
        Ok(())
    }

    pub fn select_round(
        &mut self,
        lock: &RoundLock,
        recording: Recording,
        user_confirm: bool,
        run_key: Option<String>,
    ) -> Result<Round> {
        self.check_checkout(lock)?;
        let branch = self
            .branch
            .as_deref()
            .context("check out a named Target branch")?;
        let on_base = self.on_base();
        ensure!(
            user_confirm || !on_base,
            "starting a regression on pr_base requires user approval and `run --user-confirm`"
        );
        ensure!(
            !user_confirm || on_base,
            "run --user-confirm applies only on pr_base; resume the current work branch with run"
        );
        let active = open_lock(&internal_runtime::root(&self.root).join("event-replay.lock"))?;
        active
            .try_lock()
            .context("another event Replay is active for this Target")?;
        let branch = if on_base {
            git::next_branch(&self.root, |branch| self.round_path(branch).exists())?
        } else {
            branch.to_string()
        };
        let path = self.round_path(&branch);
        let (mut inactive, api_backlog) = if let Some(mut current) = self.branch_rounds()? {
            if current.active.recording_id == recording.id {
                current.active.validate_recording(&recording)?;
                current.active.validate_run_key(run_key.as_deref())?;
                return Ok(current.into_active());
            }
            let api_backlog = current.take_api_backlog();
            current.active.workflow.clear_runtime_handles();
            current
                .inactive
                .insert(current.active.recording_id.clone(), current.active);
            (current.inactive, api_backlog)
        } else {
            (BTreeMap::new(), ApiBacklog::default())
        };
        let mut round = if let Some(mut round) = inactive.remove(&recording.id) {
            round.workflow.load_case_dispatch(&path)?;
            round.validate_recording(&recording)?;
            round.validate_run_key(run_key.as_deref())?;
            round
        } else {
            self.new_round(branch, recording, run_key)?
        };
        round.api_inventory = None;
        let rounds = BranchRounds {
            active: round,
            inactive,
            api_backlog: Some(api_backlog),
        };
        // Publish the binding before switching so an interruption after Git changes HEAD
        // still leaves a resumable round on the new branch.
        self.check_checkout(lock)?;
        persist_branch_rounds(&path, &rounds)?;
        let round = rounds.into_active();
        if on_base {
            self.check_checkout(lock)?;
            if let Err(error) = git::switch(&self.root, &round.branch, &self.head) {
                if git::checkout(&self.root).is_ok_and(|(branch, _)| branch == self.branch) {
                    let _ = fs::remove_file(&path);
                }
                return Err(error)
                    .context("failed to enter the Replay branch; inspect status before retrying");
            }
            self.branch = Some(round.branch.clone());
            self.check_checkout(lock)?;
        }
        Ok(round)
    }

    fn new_round(
        &self,
        branch: String,
        recording: Recording,
        run_key: Option<String>,
    ) -> Result<Round> {
        let run_key = run_key.unwrap_or_else(|| format!("replay-{}", Uuid::new_v4().simple()));
        validate_run_key(&run_key)?;
        ensure!(
            self.run_key_available(&run_key, &recording.id)?,
            "run key {run_key:?} already belongs to another round for this recording"
        );
        ensure!(
            status_e2e_event_session(&self.root, &recording.root, Some(&run_key), None)?.state
                == E2eEventSessionState::NotStarted,
            "run key {run_key:?} already has attempts for this recording"
        );
        Ok(Round {
            branch,
            pr_base: self.pr_base.clone(),
            base_commit: self.head.clone(),
            recording_id: recording.id,
            recording_identity: recording.identity,
            run_key,
            attempted_engines: BTreeSet::new(),
            api_inventory: None,
            api_backlog: ApiBacklog::default(),
            workflow: Workflow::default(),
        })
    }

    pub fn save_round(&self, lock: &RoundLock, mut round: Round) -> Result<Round> {
        self.check_checkout(lock)?;
        ensure!(
            self.branch.as_deref() == Some(&round.branch)
                && !self.on_base()
                && self.pr_base == round.pr_base,
            "cannot update a round from a different branch or pr_base"
        );
        let path = self.round_path(&round.branch);
        let mut rounds = self.branch_rounds()?.context("current round disappeared")?;
        let current = &rounds.active;
        ensure!(
            current.branch == round.branch
                && current.pr_base == round.pr_base
                && current.recording_id == round.recording_id
                && current.recording_identity == round.recording_identity
                && current.base_commit == round.base_commit
                && current.run_key == round.run_key,
            "round identity changed during be-replay operation"
        );
        rounds.api_backlog = Some(std::mem::take(&mut round.api_backlog));
        rounds.active = round;
        persist_branch_rounds(&path, &rounds)?;
        Ok(rounds.into_active())
    }

    fn rounds_dir(&self) -> PathBuf {
        rounds_dir(&self.root)
    }

    fn round_path(&self, branch: &str) -> PathBuf {
        let digest = policy_evidence::digest(branch.as_bytes());
        self.rounds_dir().join(format!("{}.json", &digest[7..]))
    }

    fn run_key_available(&self, run_key: &str, recording_id: &str) -> Result<bool> {
        let Some(entries) = optional_entries(&self.rounds_dir())? else {
            return Ok(true);
        };
        for entry in entries {
            let path = entry?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "json")
                && let Some(rounds) = read_rounds(&path)?
                && (matches_recording_key(&rounds.active, recording_id, run_key)
                    || rounds
                        .inactive
                        .get(recording_id)
                        .is_some_and(|round| matches_recording_key(round, recording_id, run_key)))
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl Round {
    pub fn needs_api_inventory(&self, head: &str) -> bool {
        self.api_inventory
            .as_ref()
            .is_none_or(|inventory| inventory.target_commit != head)
    }

    pub fn ungrouped_apis(&self) -> usize {
        self.api_inventory
            .as_ref()
            .map_or(0, |inventory| inventory.ungrouped)
    }

    pub fn refresh_api_inventory(&mut self, inventory: &[RecordedApi], head: &str) {
        let ungrouped = inventory.iter().filter(|api| api.group.is_none()).count();
        self.api_backlog.observe(inventory);
        // Only resume API-only work in older rounds. A catalog refresh after
        // a pass must never regenerate a second review of the same methods.
        if ungrouped == 0 && self.workflow.pending_api_work() && !self.workflow.case_batch_active()
        {
            self.workflow
                .refresh_api_work(inventory, &self.api_backlog, head);
        }
        self.api_inventory = Some(ApiInventoryState {
            target_commit: head.to_owned(),
            ungrouped,
        });
    }

    pub fn engine_retry_available(
        &self,
        repo: &Repository,
        attempt: &E2eEventSessionResult,
    ) -> Result<bool> {
        Ok(self.engine_retry_blocker(repo, attempt, 0, None)?.is_none())
    }

    pub fn fresh_engine_for_case_batch(
        &self,
        repo: &Repository,
        attempt: &E2eEventSessionResult,
    ) -> bool {
        let installed = build_info::ENGINE_FINGERPRINT;
        attempt.target_commit.as_deref() == Some(repo.head.as_str())
            && attempt
                .engine_revision
                .as_deref()
                .is_some_and(|previous| previous != installed)
            && !self.attempted_engines.contains(installed)
    }

    pub fn engine_retry_blocker(
        &self,
        repo: &Repository,
        attempt: &E2eEventSessionResult,
        pending_engine_gaps: usize,
        setup_failure: Option<&E2eEventSessionResult>,
    ) -> Result<Option<EngineRetryBlocker>> {
        use EngineRetryBlocker::*;

        let engine = build_info::ENGINE_FINGERPRINT;
        let (Some(previous), Some(commit)) = (
            attempt.engine_revision.as_deref(),
            attempt.target_commit.as_deref(),
        ) else {
            return Ok(Some(MissingAttemptIdentity));
        };
        Ok(if previous == engine {
            Some(CurrentEngine)
        } else if self.attempted_engines.contains(engine)
            && !setup_failure
                .is_some_and(|failed| failed.engine_revision.as_deref() == Some(engine))
        {
            Some(EngineAlreadyTried)
        } else if self.workflow.has_candidate(attempt) {
            Some(RegisteredCandidate)
        } else if pending_engine_gaps == 0
            && !execution_identity::configuration_only_between(
                &repo.root,
                commit,
                setup_failure
                    .and_then(|failed| failed.target_commit.as_deref())
                    .unwrap_or(&repo.head),
            )?
        {
            Some(TargetRevisionChanged)
        } else {
            None
        })
    }

    pub fn note_engine_attempt(&mut self, attempt: &E2eEventSessionResult) -> bool {
        attempt
            .engine_revision
            .as_ref()
            .is_some_and(|revision| self.attempted_engines.insert(revision.clone()))
    }

    pub fn validate_run_key(&self, key: Option<&str>) -> Result<()> {
        ensure!(
            key.is_none_or(|key| key == self.run_key),
            "recording {} already uses run key {} on this branch",
            self.recording_id,
            self.run_key
        );
        Ok(())
    }

    pub fn validate_recording(&self, recording: &Recording) -> Result<()> {
        recording.validate_identity(&self.recording_id, &self.recording_identity)
    }
}

impl Recording {
    fn validate_identity(&self, id: &str, identity: &str) -> Result<()> {
        ensure!(
            self.id == id && self.identity == identity,
            "selected Source recording changed since this round was confirmed"
        );
        Ok(())
    }

    pub fn load(root: &Path, id: &str) -> Result<Self> {
        ensure!(
            valid_recording_id(id),
            "recording run ID must contain 14 digits"
        );
        let path = recording_directory(root).join(id);
        let path = fs::canonicalize(&path)
            .with_context(|| format!("resolve Source recording {}", path.display()))?;
        let (root, manifest) = recording::manifest(&path)?;
        ensure!(
            root == path && manifest.run_id == id,
            "recording manifest does not match the selected run ID"
        );
        ensure!(
            manifest.readable_session(),
            "Source session capture is incomplete (capture_failures={}, inventory_gaps={}, pending={}); inspect {}",
            manifest.coverage.capture_failures,
            manifest.coverage.inventory_gaps,
            manifest.coverage.pending.len(),
            root.join(MANIFEST_FILE).display(),
        );
        ensure!(
            manifest
                .files
                .iter()
                .any(|file| file.path == "events.tsv" && file.length > 0),
            "recording has no sealed Source event stream"
        );
        Ok(Self {
            id: id.to_string(),
            root,
            identity: policy_evidence::digest(&serde_json::to_vec(&manifest)?),
        })
    }
}

pub(super) fn recordings(root: &Path) -> Result<Vec<String>> {
    let Some(entries) = optional_entries(&recording_directory(root))? else {
        return Ok(Vec::new());
    };
    let mut ids = Vec::new();
    for entry in entries {
        if let Ok(id) = entry?.file_name().into_string()
            && valid_recording_id(&id)
            && Recording::load(root, &id).is_ok()
        {
            ids.push(id);
        }
    }
    ids.sort_unstable_by(|left, right| right.cmp(left));
    Ok(ids)
}

pub(super) fn is_full_commit_id(commit: &str) -> bool {
    matches!(commit.len(), 40 | 64) && commit.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_recording_id(id: &str) -> bool {
    id.len() == 14 && id.bytes().all(|byte| byte.is_ascii_digit())
}

fn validate_run_key(run_key: &str) -> Result<()> {
    ensure!(
        !run_key.is_empty()
            && !matches!(run_key, "." | "..")
            && run_key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)),
        "run key must contain only ASCII letters, digits, '.', '_', or '-'"
    );
    Ok(())
}

#[derive(Debug)]
pub(crate) struct MissingCaseIndex(pub PathBuf);

impl std::fmt::Display for MissingCaseIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "missing Case assignments {}", self.0.display())
    }
}

pub(crate) fn rounds_dir(target: &Path) -> PathBuf {
    internal_runtime::root(target).join("replay-rounds")
}

fn recording_directory(target: &Path) -> PathBuf {
    target.join(LOCAL_ARTIFACTS_ROOT).join("recordings")
}

fn optional_entries(path: &Path) -> Result<Option<fs::ReadDir>> {
    match fs::read_dir(path) {
        Ok(entries) => Ok(Some(entries)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read directory {}", path.display())),
    }
}

fn matches_recording_key(round: &Round, recording_id: &str, key: &str) -> bool {
    round.recording_id == recording_id && round.run_key == key
}

fn read_rounds(path: &Path) -> Result<Option<BranchRounds>> {
    let Some((bytes, snapshot)) = read_round_bytes(path)? else {
        return Ok(None);
    };
    let mut rounds: BranchRounds = parse_round(&bytes, path)?;
    action_checkpoint::load(path, &snapshot, &mut rounds.active)?;
    rounds.active.workflow.load_case_dispatch(path)?;
    Ok(Some(rounds))
}

fn read_round_bytes(path: &Path) -> Result<Option<(Vec<u8>, action_checkpoint::SnapshotStamp)>> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("read Replay round {}", path.display()));
        }
    };
    let metadata = file.metadata()?;
    let mut bytes = Vec::with_capacity(metadata.len().try_into()?);
    file.read_to_end(&mut bytes)?;
    ensure!(
        bytes.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{'),
        "Replay round {} must be a JSON object",
        path.display()
    );
    Ok(Some((bytes, (&metadata).into())))
}

fn parse_round<'a, T: Deserialize<'a>>(bytes: &'a [u8], path: &Path) -> Result<T> {
    serde_json::from_slice(bytes).with_context(|| format!("parse Replay round {}", path.display()))
}

fn persist_branch_rounds(path: &Path, rounds: &BranchRounds) -> Result<()> {
    persist(path, rounds)?;
    if let Err(error) =
        action_checkpoint::publish_round(path, &rounds.active, StatusDecisions::default())
    {
        // The checkpoint is derived from the committed snapshot. A later
        // status call can reconstruct it if this best-effort publication fails.
        tracing::debug!(%error, "could not refresh Replay action checkpoint");
    }
    Ok(())
}

pub(crate) fn persist(path: &Path, value: &impl Serialize) -> Result<()> {
    let directory = path.parent().context("round path has no parent")?;
    fs::create_dir_all(directory)?;
    let temporary = directory.join(format!(".round-{}.tmp", Uuid::new_v4().simple()));
    let result = (|| -> Result<()> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
        serde_json::to_writer(&mut writer, value)?;
        writer.write_all(b"\n")?;
        writer.flush()?;
        drop(writer);
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result.with_context(|| format!("save Replay round {}", path.display()))
}

fn open_lock(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("open Replay lock {}", path.display()))
}
