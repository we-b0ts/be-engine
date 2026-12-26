//! Selective status reads of an immutable branch snapshot.
use std::borrow::Borrow;

use serde::de::IgnoredAny;
use serde_json::value::RawValue;

use super::*;

type StoredRoundView<'a, A> = StoredBranchRounds<&'a RawValue, &'a RawValue, A>;

#[derive(Debug, Deserialize, Serialize, Eq, PartialEq)]
pub(crate) struct RoundLocation {
    branch: String,
    pr_base: String,
    base_commit: String,
    pub recording_id: String,
    recording_identity: String,
    pub run_key: String,
}

impl RoundLocation {
    pub(super) fn selected(&self, repo: &Repository, id: Option<&str>) -> bool {
        repo.matches_branch(&self.branch, &self.pr_base)
            && id.is_none_or(|id| id == self.recording_id)
    }

    pub(crate) fn load_recording(&self, repo: &Repository) -> Result<Recording> {
        let recording = Recording::load(&repo.root, &self.recording_id)?;
        recording.validate_identity(&self.recording_id, &self.recording_identity)?;
        Ok(recording)
    }
}

impl From<&Round> for RoundLocation {
    fn from(round: &Round) -> Self {
        Self {
            branch: round.branch.clone(),
            pr_base: round.pr_base.clone(),
            base_commit: round.base_commit.clone(),
            recording_id: round.recording_id.clone(),
            recording_identity: round.recording_identity.clone(),
            run_key: round.run_key.clone(),
        }
    }
}

/// Reuse the parsed active round across one watch. Both files are checked under
/// the round lock on each tick. A change in either makes the next read reload.
#[derive(Default)]
pub(crate) struct RoundInspectionCache {
    input: Option<InspectionInput>,
    round: Option<Round>,
}

#[derive(Eq, PartialEq)]
struct InspectionInput {
    path: PathBuf,
    actions: Option<SnapshotStamp>,
}

impl RoundInspectionCache {
    pub(crate) fn retain(&mut self, round: Round) {
        if self.input.is_some() {
            self.round = Some(round);
        }
    }
}

impl<W, I: Borrow<RawValue>, A> StoredBranchRounds<W, I, A> {
    fn location(
        &self,
        repo: &Repository,
        path: &Path,
        id: Option<&str>,
    ) -> Result<Option<RoundLocation>> {
        ensure!(
            repo.matches_branch(&self.branch, &self.pr_base),
            "stored round does not match the current branch and configured pr_base"
        );
        let mut selected = id
            .is_none_or(|id| id == self.recording_id)
            .then(|| RoundLocation {
                branch: self.branch.clone(),
                pr_base: self.pr_base.clone(),
                base_commit: self.base_commit.clone(),
                recording_id: self.recording_id.clone(),
                recording_identity: self.recording_identity.clone(),
                run_key: self.run_key.clone(),
            });
        for (key, raw) in &self.inactive {
            let location: RoundLocation = parse_round(raw.borrow().get().as_bytes(), path)?;
            ensure!(
                location.recording_id == *key
                    && *key != self.recording_id
                    && repo.matches_branch(&location.branch, &location.pr_base),
                "stored round does not match the current branch and configured pr_base"
            );
            if id == Some(key.as_str()) {
                selected = Some(location);
            }
        }
        Ok(selected)
    }
}

impl Repository {
    pub fn has_round_snapshot(&self) -> Result<bool> {
        self.round_snapshot_path()
            .map(|p| p.try_exists())
            .transpose()
            .map(|v| v.unwrap_or(false))
            .map_err(Into::into)
    }

    fn round_inspection(&self) -> Result<Option<(PathBuf, Vec<u8>, SnapshotStamp)>> {
        let Some(path) = self.round_snapshot_path() else {
            return Ok(None);
        };
        Ok(read_round_bytes(&path)?.map(|(bytes, stamp)| (path, bytes, stamp)))
    }

    pub fn inspect_round(
        &self,
        id: Option<&str>,
        cache: &mut RoundInspectionCache,
    ) -> Result<(Option<Round>, bool)> {
        let Some(path) = self.round_snapshot_path() else {
            *cache = RoundInspectionCache::default();
            return Ok((None, false));
        };
        let actions = SnapshotStamp::read(&action_checkpoint::path_for(&path))?;
        if let (Some(cached), Some(round)) = (&cache.input, cache.round.take())
            && cached.path == path
            && cached.actions == actions
            && self.matches_branch(&round.branch, &round.pr_base)
            && id.is_none_or(|id| id == round.recording_id)
            && let Some(source) = &round.source
            && source.current(&path)?
        {
            return Ok((Some(round), false));
        }
        cache.input = None;
        let Some((bytes, stamp)) = read_round_bytes(&path)? else {
            return Ok((None, false));
        };
        let (mut round, inactive, backlog) = if id.is_none() {
            // The common path parses the workflow once, directly into its
            // typed representation. Archived workflows remain opaque.
            let stored: StoredBranchRounds = parse_round(&bytes, &path)?;
            stored.location(self, &path, None)?;
            stored.into_parts(|workflow| workflow)
        } else {
            let view: StoredRoundView<'_, ApiBacklog> = parse_round(&bytes, &path)?;
            let Some(location) = view.location(self, &path, id)? else {
                return Ok((None, true));
            };
            if location.recording_id != view.recording_id {
                let raw = view.inactive[&location.recording_id];
                return Ok((Some(parse_round(raw.get().as_bytes(), &path)?), true));
            }
            let workflow = parse_round(view.workflow.get().as_bytes(), &path)?;
            let (round, inactive, backlog) = view.into_parts(|_| workflow);
            (
                round,
                inactive
                    .into_iter()
                    .map(|(id, raw)| (id, raw.to_owned()))
                    .collect(),
                backlog,
            )
        };
        if let Some(backlog) = backlog {
            round.api_backlog = backlog;
        } else {
            // Only snapshots without a branch backlog need to reconstruct it.
            round.workflow.restore_api_backlog(&mut round.api_backlog);
            for raw in inactive.values() {
                let archived: Round = parse_round(raw.get().as_bytes(), &path)?;
                archived
                    .workflow
                    .restore_api_backlog(&mut round.api_backlog);
            }
        }
        action_checkpoint::load(&path, &stamp, &mut round)?;
        round.workflow.load_case_dispatch(&path)?;
        round.bind(stamp, inactive)?;
        cache.input = Some(InspectionInput { path, actions });
        Ok((Some(round), false))
    }

    pub fn inspect_round_location(&self, id: Option<&str>) -> Result<Option<RoundLocation>> {
        // Historical and evidence queries only need the active binding.
        // Fall back to the snapshot for legacy data and inactive recordings.
        if let Ok(Some(checkpoint)) = self.status_checkpoint(id) {
            return Ok(Some(checkpoint.into_location()));
        }
        let Some((path, bytes, _)) = self.round_inspection()? else {
            return Ok(None);
        };
        let view: StoredRoundView<'_, IgnoredAny> = parse_round(&bytes, &path)?;
        view.location(self, &path, id)
    }
}

/// Reservation checks depend only on recording/run bindings. In particular,
/// unrelated Case indexes and old worker projections need never be opened.
pub(super) fn has_run(path: &Path, id: &str, key: &str) -> Result<bool> {
    let Some((bytes, _)) = read_round_bytes(path)? else {
        return Ok(false);
    };
    let view: StoredRoundView<'_, IgnoredAny> = parse_round(&bytes, path)?;
    if view.recording_id == id && view.run_key == key {
        return Ok(true);
    }
    let Some(raw) = view.inactive.get(id) else {
        return Ok(false);
    };
    let archived: RoundLocation = parse_round(raw.get().as_bytes(), path)?;
    ensure!(
        archived.recording_id == id,
        "stored recording does not match its key"
    );
    Ok(archived.run_key == key)
}
