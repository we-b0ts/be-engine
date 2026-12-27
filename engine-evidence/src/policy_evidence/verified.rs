//! Carry the digest of the bytes actually verified into an evidence plan.
//! Only native identities old enough to distinguish same-tick edits can
//! substitute for a later digest check.
use super::*;
use crate::dependency_index::FileStamp;
use std::{io::Read, time::SystemTime};

#[derive(Debug)]
pub struct VerifiedInventory {
    pub payload: PathBuf,
    pub artifacts: Vec<VerifiedArtifact>,
}

#[derive(Debug)]
pub struct VerifiedArtifact {
    pub path: PathBuf,
    pub sha256: String,
    pub length: u64,
    pub stable_stamp: Option<FileStamp>,
}

impl VerifiedArtifact {
    pub(super) fn verify(path: &Path, sha256: &str, limit: u64) -> Result<Self> {
        Self::check(path, sha256, limit, |size| {
            Ok((storage::file_digest(path, size)?, ()))
        })
        .map(|(file, ())| file)
    }

    pub(super) fn read(path: &Path, sha256: &str, limit: u64) -> Result<(Self, Vec<u8>)> {
        Self::check(path, sha256, limit, |size| {
            let bound = size
                .checked_add(1)
                .context("policy artifact length overflow")?;
            let mut bytes = Vec::with_capacity(usize::try_from(bound)?);
            std::fs::File::open(path)?
                .take(bound)
                .read_to_end(&mut bytes)?;
            ensure!(
                bytes.len() as u64 == size,
                "policy artifact changed while reading"
            );
            Ok((digest(&bytes), bytes))
        })
    }

    fn check<T>(
        path: &Path,
        sha256: &str,
        limit: u64,
        read: impl FnOnce(u64) -> Result<(String, T)>,
    ) -> Result<(Self, T)> {
        let started = SystemTime::now();
        let before = FileStamp::read_native(path)?;
        ensure!(
            before.size <= limit,
            "policy artifact exceeds its size budget"
        );
        let (actual, value) = read(before.size)?;
        ensure!(
            actual == sha256 && FileStamp::read_native(path)? == before,
            "policy artifact changed after publication: {}",
            path.display()
        );
        Ok((
            Self {
                path: path.to_owned(),
                sha256: actual,
                length: before.size,
                stable_stamp: before.stable_before(started).then_some(before),
            },
            value,
        ))
    }
}
