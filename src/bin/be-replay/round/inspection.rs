//! Selective status reads of an immutable branch snapshot.
use serde::de::IgnoredAny;
use serde_json::value::RawValue;

use super::*;

type StoredRoundView<'a, A> = StoredBranchRounds<&'a RawValue, &'a RawValue, A>;

#[derive(Deserialize, Serialize)]
pub(crate) struct RoundLocation {
    branch: String,
    pr_base: String,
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
    snapshot: action_checkpoint::SnapshotStamp,
    actions: Option<action_checkpoint::SnapshotStamp>,
}

impl RoundInspectionCache {
    pub(crate) fn retain(&mut self, round: Round) {
        if self.input.is_some() {
            self.round = Some(round);
        }
    }
}

impl<A> StoredRoundView<'_, A> {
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
                recording_id: self.recording_id.clone(),
                recording_identity: self.recording_identity.clone(),
                run_key: self.run_key.clone(),
            });
        for (key, raw) in &self.inactive {
            let location: RoundLocation = parse_round(raw.get().as_bytes(), path)?;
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

    fn round_inspection(
        &self,
    ) -> Result<Option<(PathBuf, Vec<u8>, action_checkpoint::SnapshotStamp)>> {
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
        let actions = action_checkpoint::SnapshotStamp::read(&action_checkpoint::path_for(&path))?;
        if let (Some(cached), Some(round)) = (&cache.input, cache.round.take())
            && cached.path == path
            && cached.actions == actions
            && self.matches_branch(&round.branch, &round.pr_base)
            && id.is_none_or(|id| id == round.recording_id)
            && action_checkpoint::SnapshotStamp::read(&path)?.as_ref() == Some(&cached.snapshot)
        {
            return Ok((Some(round), false));
        }
        cache.input = None;
        let Some((bytes, stamp)) = read_round_bytes(&path)? else {
            return Ok((None, false));
        };
        let view: StoredRoundView<'_, ApiBacklog> = parse_round(&bytes, &path)?;
        let needs_switch = id.is_some_and(|id| id != view.recording_id);
        let Some(location) = view.location(self, &path, id)? else {
            return Ok((None, needs_switch));
        };
        if needs_switch {
            let raw = view.inactive[&location.recording_id];
            return Ok((Some(parse_round(raw.get().as_bytes(), &path)?), true));
        }
        let mut round = if view.api_backlog.is_none() {
            // Older snapshots reconstruct the shared backlog from all rounds.
            let rounds: BranchRounds = parse_round(&bytes, &path)?;
            rounds.into_active()
        } else {
            let workflow = parse_round(view.workflow.get().as_bytes(), &path)?;
            let (mut round, _, backlog) = view.into_parts(|_| workflow);
            round.api_backlog = backlog.expect("stored backlog is present");
            round
        };
        action_checkpoint::load(&path, &stamp, &mut round)?;
        round.workflow.load_case_dispatch(&path)?;
        cache.input = Some(InspectionInput {
            path,
            snapshot: stamp,
            actions,
        });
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
