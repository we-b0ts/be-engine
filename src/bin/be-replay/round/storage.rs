//! Atomic JSON publication and file versions shared by the round, its
//! immutable Case index and disposable status projections.
use std::{
    io::{BufWriter, Read, Write},
    os::unix::fs::MetadataExt,
};

use super::*;

#[derive(Debug, Clone, Copy, Deserialize, Serialize, Eq, PartialEq)]
pub(crate) struct SnapshotStamp {
    device: u64,
    inode: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    length: u64,
}

impl SnapshotStamp {
    pub(crate) fn read(path: &Path) -> Result<Option<Self>> {
        match fs::metadata(path) {
            Ok(metadata) => Ok(Some(Self::from(&metadata))),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).with_context(|| format!("inspect {}", path.display())),
        }
    }

    pub(crate) fn read_artifact(path: &Path) -> Result<Option<Self>> {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                ensure!(
                    metadata.is_file(),
                    "invalid Replay artifact {}",
                    path.display()
                );
                Ok(Some(Self::from(&metadata)))
            }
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

#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
pub(crate) struct ArtifactStamp {
    pub path: PathBuf,
    pub stamp: SnapshotStamp,
}

impl ArtifactStamp {
    pub(super) fn unchanged(artifact: Option<&Self>) -> Result<bool> {
        match artifact {
            Some(artifact) => {
                Ok(SnapshotStamp::read_artifact(&artifact.path)? == Some(artifact.stamp))
            }
            None => Ok(true),
        }
    }
}

pub(super) fn read_round_bytes(path: &Path) -> Result<Option<(Vec<u8>, SnapshotStamp)>> {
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

pub(super) fn parse_round<'a, T: Deserialize<'a>>(bytes: &'a [u8], path: &Path) -> Result<T> {
    serde_json::from_slice(bytes).with_context(|| format!("parse Replay round {}", path.display()))
}

pub(crate) fn persist(path: &Path, value: &impl Serialize) -> Result<()> {
    publish(path, |writer| Ok(serde_json::to_writer(writer, value)?))
}

/// The caller already serialized these exact bytes for the content digest.
pub(crate) fn persist_serialized(path: &Path, json: &[u8]) -> Result<()> {
    publish(path, |writer| Ok(writer.write_all(json)?))
}

fn publish(path: &Path, write: impl FnOnce(&mut BufWriter<File>) -> Result<()>) -> Result<()> {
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
        write(&mut writer)?;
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
