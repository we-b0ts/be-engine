//! Small action publications tied to an immutable round snapshot.
use std::os::unix::fs::MetadataExt;

use super::*;
use crate::handoff::coordinator::Coordinator;

#[derive(Deserialize, Serialize, Eq, PartialEq)]
pub(super) struct SnapshotStamp {
    device: u64,
    inode: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    length: u64,
}

impl SnapshotStamp {
    pub(super) fn read(path: &Path) -> Result<Option<Self>> {
        match fs::metadata(path) {
            Ok(metadata) => Ok(Some(Self::from(&metadata))),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).with_context(|| format!("inspect {}", path.display())),
        }
    }
}

impl From<&fs::Metadata> for SnapshotStamp {
    fn from(metadata: &fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
            length: metadata.len(),
        }
    }
}

#[derive(Deserialize, Serialize)]
struct ActionCheckpoint<C> {
    snapshot: SnapshotStamp,
    coordinator: C,
}

pub(super) fn path_for(round_path: &Path) -> PathBuf {
    round_path.with_extension("actions")
}

pub(super) fn load(round_path: &Path, snapshot: &SnapshotStamp, round: &mut Round) -> Result<()> {
    let path = path_for(round_path);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    let checkpoint: ActionCheckpoint<Coordinator> = parse_round(&bytes, &path)?;
    if checkpoint.snapshot == *snapshot {
        round.workflow.coordinator = checkpoint.coordinator;
    }
    Ok(())
}

impl Repository {
    pub(crate) fn publish_actions(&self, lock: &RoundLock, round: &Round) -> Result<()> {
        self.check_checkout(lock)?;
        let path = self.round_path(&round.branch);
        let snapshot = SnapshotStamp::from(&fs::metadata(&path)?);
        persist(
            &path_for(&path),
            &ActionCheckpoint {
                snapshot,
                coordinator: &round.workflow.coordinator,
            },
        )
    }
}
