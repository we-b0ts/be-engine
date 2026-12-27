//! Compact coordinator state for action publication and live status.

use super::*;
use crate::event_session::{SettledWorkStatus, TargetRetryStatus};
use crate::handoff::{RunningWorkers, coordinator::Coordinator};

#[derive(Deserialize, Serialize)]
#[serde(bound(
    deserialize = "C: Deserialize<'de>, R: Deserialize<'de>, T: Deserialize<'de>, W: Deserialize<'de>"
))]
struct ActionCheckpoint<C, R, T, W> {
    snapshot: SnapshotStamp,
    coordinator: C,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    running: Option<R>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_retry: Option<T>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    settled_work: Option<W>,
}

#[derive(Deserialize, Serialize)]
struct RunningRound {
    location: RoundLocation,
    workers: RunningWorkers,
    case_index: Option<ArtifactStamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    review: Option<crate::handoff::guidance::CaseProgress>,
}

pub(crate) struct StatusCheckpoint {
    snapshot: SnapshotStamp,
    running: RunningRound,
    pub coordinator: Coordinator,
    pub target_retry: Option<TargetRetryStatus>,
    pub settled_work: Option<SettledWorkStatus>,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct StatusDecisions<'a> {
    pub target_retry: Option<&'a TargetRetryStatus>,
    pub settled_work: Option<&'a SettledWorkStatus>,
}

impl StatusDecisions<'_> {
    pub fn is_empty(self) -> bool {
        self.target_retry.is_none() && self.settled_work.is_none()
    }
}

impl StatusCheckpoint {
    pub fn case_progress(&self) -> Option<&crate::handoff::guidance::CaseProgress> {
        self.running.review.as_ref()
    }

    pub fn location(&self) -> &RoundLocation {
        &self.running.location
    }

    pub fn into_location(self) -> RoundLocation {
        self.running.location
    }

    pub fn next_worker(&self) -> Option<serde_json::Value> {
        self.running.workers.next_action()
    }
}

pub(super) fn path_for(round_path: &Path) -> PathBuf {
    round_path.with_extension("actions")
}

type StoredCheckpoint =
    ActionCheckpoint<Coordinator, RunningRound, TargetRetryStatus, SettledWorkStatus>;

fn read(round_path: &Path) -> Result<Option<StoredCheckpoint>> {
    let path = path_for(round_path);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    // The branch snapshot holds every accepted receipt. A partial or
    // obsolete projection must never prevent re-reading that snapshot.
    match serde_json::from_slice(&bytes) {
        Ok(checkpoint) => Ok(Some(checkpoint)),
        Err(error) => {
            tracing::debug!(%error, path=%path.display(), "rebuilding Replay action checkpoint");
            Ok(None)
        }
    }
}

pub(super) fn load(round_path: &Path, stamp: &SnapshotStamp, round: &mut Round) -> Result<()> {
    if let Some(checkpoint) = read(round_path)?
        && checkpoint.snapshot == *stamp
    {
        round.workflow.coordinator = checkpoint.coordinator;
    }
    Ok(())
}

pub(super) fn publish_round(
    path: &Path,
    round: &Round,
    snapshot: SnapshotStamp,
    decisions: StatusDecisions<'_>,
) -> Result<()> {
    let case_index = round.workflow.case_index_stamp()?;
    let running = (!round
        .workflow
        .timer_review
        .as_ref()
        .is_some_and(|review| review.publishing()))
    .then(|| RunningRound {
        location: round.into(),
        workers: round.workflow.running_workers(),
        case_index,
        review: round.workflow.case_progress(),
    });
    persist(
        &path_for(path),
        &ActionCheckpoint {
            snapshot,
            coordinator: &round.workflow.coordinator,
            running,
            target_retry: decisions.target_retry,
            settled_work: decisions.settled_work,
        },
    )
}

impl Repository {
    pub(crate) fn status_checkpoint(&self, id: Option<&str>) -> Result<Option<StatusCheckpoint>> {
        let Some(path) = self.round_snapshot_path() else {
            return Ok(None);
        };
        let Some(ActionCheckpoint {
            snapshot,
            coordinator,
            running: Some(running),
            target_retry,
            settled_work,
        }) = read(&path)?
        else {
            return Ok(None);
        };
        if !running.location.selected(self, id)
            || SnapshotStamp::read(&path)?.as_ref() != Some(&snapshot)
            || !ArtifactStamp::unchanged(running.case_index.as_ref())?
        {
            return Ok(None);
        }
        Ok(Some(StatusCheckpoint {
            snapshot,
            running,
            coordinator,
            target_retry,
            settled_work,
        }))
    }

    pub(crate) fn publish_checkpoint_actions(
        &self,
        lock: &RoundLock,
        status: &StatusCheckpoint,
    ) -> Result<()> {
        self.check_checkout(lock)?;
        let path = self
            .round_snapshot_path()
            .context("no active round snapshot")?;
        ensure!(
            SnapshotStamp::read(&path)? == Some(status.snapshot)
                && ArtifactStamp::unchanged(status.running.case_index.as_ref())?,
            "Replay round changed during status; inspect status again"
        );
        persist(
            &path_for(&path),
            &ActionCheckpoint {
                snapshot: status.snapshot,
                coordinator: &status.coordinator,
                running: Some(&status.running),
                target_retry: status.target_retry.as_ref(),
                settled_work: status.settled_work.as_ref(),
            },
        )
    }

    pub(crate) fn publish_actions(
        &self,
        lock: &RoundLock,
        round: &Round,
        decisions: StatusDecisions<'_>,
    ) -> Result<()> {
        self.check_checkout(lock)?;
        let path = self.round_path(&round.branch);
        let stamp = round.snapshot(&path)?;
        publish_round(&path, round, stamp, decisions)
    }
}
