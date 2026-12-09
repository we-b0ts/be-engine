//! File metadata for Replay timer inputs selected by the current configuration.

use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use traffic_e2e::execution_identity;

use crate::round::SnapshotStamp;

#[derive(Deserialize, Serialize, PartialEq, Eq)]
pub(super) struct TimerPlanStamps {
    plan_path: PathBuf,
    plan: Option<SnapshotStamp>,
    corrections: Option<SnapshotStamp>,
    policy: Option<SnapshotStamp>,
}

impl TimerPlanStamps {
    pub(super) fn read(root: &Path, recording_id: &str) -> Result<Self> {
        let [plan_path, corrections, policy] =
            execution_identity::session_timer_plan_paths(root, recording_id)?;
        Ok(Self {
            plan: SnapshotStamp::read(&plan_path)?,
            plan_path,
            corrections: SnapshotStamp::read(&corrections)?,
            policy: SnapshotStamp::read(&policy)?,
        })
    }
}
