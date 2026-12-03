//! Selective status reads of an immutable branch snapshot.
use serde::de::IgnoredAny;
use serde_json::value::RawValue;

use super::*;

type StoredRoundView<'a, A> = StoredBranchRounds<&'a RawValue, &'a RawValue, A>;

#[derive(Deserialize)]
pub(crate) struct RoundLocation {
    branch: String,
    pr_base: String,
    pub recording_id: String,
    pub run_key: String,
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

    pub fn inspect_round(&self, id: Option<&str>) -> Result<(Option<Round>, bool)> {
        let Some((path, bytes, stamp)) = self.round_inspection()? else {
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
        if view.api_backlog.is_none() {
            // Older snapshots reconstruct the shared backlog from all rounds.
            let mut rounds: BranchRounds = parse_round(&bytes, &path)?;
            action_checkpoint::load(&path, &stamp, &mut rounds.active)?;
            return Ok((Some(rounds.into_active()), false));
        }
        let workflow = parse_round(view.workflow.get().as_bytes(), &path)?;
        let (mut round, _, backlog) = view.into_parts(|_| workflow);
        round.api_backlog = backlog.expect("stored backlog is present");
        action_checkpoint::load(&path, &stamp, &mut round)?;
        Ok((Some(round), false))
    }

    pub fn inspect_round_location(&self, id: Option<&str>) -> Result<Option<RoundLocation>> {
        let Some((path, bytes, _)) = self.round_inspection()? else {
            return Ok(None);
        };
        let view: StoredRoundView<'_, IgnoredAny> = parse_round(&bytes, &path)?;
        view.location(self, &path, id)
    }
}
