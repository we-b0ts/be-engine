//! Recording-local admission checkpoints for primary HTTP dispatch.

use std::{collections::BTreeMap, path::Path};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

#[cfg(test)]
use traffic_engine_config::project::session_inputs::DISPATCH as PATH;
use traffic_engine_config::project::session_inputs::{FROZEN_DISPATCH as FROZEN, dispatch as read};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FilePlan {
    version: u32,
    recordings: BTreeMap<String, Vec<Checkpoint>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    primary: u64,
    before_request: u64,
}

pub(super) struct PrimaryDispatch(BTreeMap<u64, u64>);

impl PrimaryDispatch {
    pub(super) fn freeze(root: &Path, recording_id: &str, report: &Path) -> Result<Self> {
        let bytes = read(root)?;
        let plan = Self::parse(bytes.as_deref(), recording_id)?;
        std::fs::write(
            report.with_file_name(FROZEN),
            bytes.as_deref().unwrap_or_default(),
        )?;
        Ok(plan)
    }

    fn parse(bytes: Option<&[u8]>, recording_id: &str) -> Result<Self> {
        let Some(bytes) = bytes else {
            return Ok(Self(BTreeMap::new()));
        };
        let mut plan: FilePlan =
            serde_json::from_slice(bytes).context("parse recording primary dispatch plan")?;
        ensure!(
            plan.version == 1,
            "unsupported primary dispatch plan version"
        );
        let mut checkpoints = BTreeMap::new();
        for checkpoint in plan.recordings.remove(recording_id).unwrap_or_default() {
            ensure!(
                checkpoint.primary > 0 && checkpoint.primary < checkpoint.before_request,
                "dispatch dependency boundary must follow its Source primary request"
            );
            ensure!(
                checkpoints
                    .insert(checkpoint.primary, checkpoint.before_request)
                    .is_none(),
                "duplicate checkpoint for Source primary sequence {}",
                checkpoint.primary
            );
        }
        Ok(Self(checkpoints))
    }

    pub(super) fn take(&mut self, sequence: u64) -> Option<u64> {
        self.0.remove(&sequence)
    }

    pub(super) fn require_reached(&self) -> Result<()> {
        ensure!(
            self.0.is_empty(),
            "primary dispatch plan includes a request absent from Replay"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_rules_apply_only_to_the_selected_recording_and_primary() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join(PATH);
        std::fs::create_dir_all(path.parent().unwrap())?;
        std::fs::write(
            &path,
            br#"{"version":1,"recordings":{"one":[{"primary":4,"before_request":7}]}}"#,
        )?;
        let report = root.path().join("report.json");
        let mut plan = PrimaryDispatch::freeze(root.path(), "one", &report)?;
        assert_eq!(plan.take(3), None);
        assert_eq!(plan.take(4), Some(7));
        assert_eq!(plan.take(4), None);
        plan.require_reached()?;
        PrimaryDispatch::freeze(root.path(), "other", &report)?.require_reached()?;
        Ok(())
    }
}
