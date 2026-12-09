//! Recording-local admission checkpoints for primary HTTP dispatch.

use std::{collections::BTreeMap, fs::File, io::Read, path::Path};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

pub(crate) const PATH: &str = ".traffic-e2e/local/session-dispatch.json";
const FROZEN: &str = "replay-primary-dispatch.json";
const LIMIT: u64 = 1024 * 1024;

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

pub(crate) fn read(root: &Path) -> Result<Option<Vec<u8>>> {
    read_file(&root.join(PATH))
}

pub(crate) fn read_frozen(report: &Path) -> Result<Option<Vec<u8>>> {
    read_file(&report.with_file_name(FROZEN))
}

fn read_file(path: &Path) -> Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= LIMIT,
        "primary dispatch plan exceeds size limit"
    );
    Ok(Some(bytes))
}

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
