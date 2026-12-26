//! Read one active workflow under the branch lock. Keep the other recordings
//! as JSON until selected, and publish only on the original inputs.
use super::*;
use serde_json::value::RawValue;

type Archived = BTreeMap<String, Box<RawValue>>;

#[derive(Debug)]
pub(super) struct Source {
    snapshot: SnapshotStamp,
    binding: RoundLocation,
    case_index: Option<ArtifactStamp>,
    archived: Archived,
}

#[derive(Serialize)]
struct Publication<'a> {
    #[serde(flatten)]
    active: &'a Round,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    inactive: &'a Archived,
    api_backlog: &'a ApiBacklog,
}

impl Source {
    pub(super) fn current(&self, path: &Path) -> Result<bool> {
        Ok(SnapshotStamp::read(path)? == Some(self.snapshot)
            && ArtifactStamp::unchanged(self.case_index.as_ref())?)
    }
}

impl Round {
    pub(super) fn bind(&mut self, snapshot: SnapshotStamp, archived: Archived) -> Result<()> {
        self.source = Some(Source {
            snapshot,
            binding: RoundLocation::from(&*self),
            case_index: self.workflow.case_index_stamp()?,
            archived,
        });
        Ok(())
    }

    fn validate_version(&self, path: &Path) -> Result<&Source> {
        let source = self.source.as_ref().context("no Replay round snapshot")?;
        ensure!(
            source.binding == RoundLocation::from(self),
            "round identity changed during be-replay operation"
        );
        ensure!(
            source.current(path)?,
            "Replay round changed during be-replay operation; inspect status again"
        );
        Ok(source)
    }

    pub(super) fn snapshot(&self, path: &Path) -> Result<SnapshotStamp> {
        Ok(self.validate_version(path)?.snapshot)
    }

    fn take_archived(&mut self, path: &Path) -> Result<Archived> {
        self.validate_version(path)?;
        Ok(self
            .source
            .take()
            .context("no Replay round snapshot")?
            .archived)
    }

    pub(super) fn archive(mut self, path: &Path) -> Result<(Archived, ApiBacklog)> {
        let mut archived = self.take_archived(path)?;
        self.workflow.clear_runtime_handles();
        archived.insert(
            self.recording_id.clone(),
            serde_json::value::to_raw_value(&self)?,
        );
        Ok((archived, self.api_backlog))
    }

    pub(super) fn store(mut self, path: &Path, archived: Archived) -> Result<Round> {
        let next_index = self.workflow.case_index_stamp()?;
        ensure!(
            ArtifactStamp::unchanged(next_index.as_ref())?,
            "Case index changed during be-replay operation; inspect status again"
        );
        persist(
            path,
            &Publication {
                active: &self,
                inactive: &archived,
                api_backlog: &self.api_backlog,
            },
        )?;
        let stamp = SnapshotStamp::from(&fs::metadata(path)?);
        self.bind(stamp, archived)?;
        if let Err(error) =
            action_checkpoint::publish_round(path, &self, stamp, StatusDecisions::default())
        {
            // Only the committed snapshot is authoritative. Failed projection
            // publication cannot roll back an accepted receipt.
            tracing::debug!(%error, "could not refresh Replay action checkpoint");
        }
        Ok(self)
    }
}

impl Repository {
    pub fn save_round(&self, lock: &RoundLock, mut round: Round) -> Result<Round> {
        self.check_checkout(lock)?;
        ensure!(
            self.matches_branch(&round.branch, &round.pr_base) && !self.on_base(),
            "cannot update a round from a different branch or pr_base"
        );
        let path = self.round_path(&round.branch);
        let archived = round.take_archived(&path)?;
        round.store(&path, archived)
    }
}
