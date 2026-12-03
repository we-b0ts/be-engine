//! Replay reads sealed ranges. Evidence readers also authenticate their contents.
use crate::source::{FileStamp, recording::ReadPurpose};
use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Metadata},
    os::unix::fs::FileExt,
    sync::Mutex,
    time::SystemTime,
};
use traffic_model::recording::LedgerFileIdentity;

#[derive(Debug)]
pub(super) enum SegmentCheck {
    Length(u64),
    Digest(SegmentSeal),
}

impl SegmentCheck {
    pub(super) fn new(identity: &LedgerFileIdentity, purpose: ReadPurpose) -> Self {
        match purpose {
            ReadPurpose::Replay => Self::Length(identity.length),
            ReadPurpose::Evidence => Self::Digest(SegmentSeal::new(identity.clone())),
        }
    }

    pub(super) fn check(&self, path: &str, file: &File, metadata: &Metadata) -> Result<()> {
        match self {
            Self::Length(expected) => check_length(path, *expected, metadata.len()),
            Self::Digest(seal) => seal.verify(file, metadata, SystemTime::now()),
        }
    }
}

pub(super) fn check_length(path: &str, expected: u64, actual: u64) -> Result<()> {
    ensure!(
        actual == expected,
        "sealed payload length changed: {path} (expected {expected}, found {actual})"
    );
    Ok(())
}

#[derive(Debug)]
pub(super) struct SegmentSeal {
    identity: LedgerFileIdentity,
    verified: Mutex<Option<FileStamp>>,
}

impl SegmentSeal {
    pub(super) fn new(identity: LedgerFileIdentity) -> Self {
        Self {
            identity,
            verified: Mutex::default(),
        }
    }

    pub(super) fn verify(
        &self,
        file: &File,
        metadata: &Metadata,
        started: SystemTime,
    ) -> Result<()> {
        let path = &self.identity.path;
        let length = metadata.len();
        check_length(path, self.identity.length, length)?;
        let stamp = FileStamp::from_metadata(metadata);
        let mut verified = self.verified.lock().expect("payload segment verification");
        if verified.as_ref() == Some(&stamp) {
            ensure!(
                stamp == FileStamp::from_metadata(&file.metadata()?),
                "sealed payload changed: {path}"
            );
            return Ok(());
        }
        let mut hash = Sha256::new();
        let mut offset = 0;
        let mut buffer = [0; 64 * 1024];
        while offset < length {
            let len = (length - offset).min(buffer.len() as u64) as usize;
            file.read_exact_at(&mut buffer[..len], offset)?;
            hash.update(&buffer[..len]);
            offset += len as u64;
        }
        ensure!(
            format!("{:x}", hash.finalize()) == self.identity.sha256
                && stamp == FileStamp::from_metadata(&file.metadata()?),
            "sealed payload changed: {path}"
        );
        *verified = stamp.stable_before(started).then_some(stamp);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, time::Duration};

    fn seal(bytes: &[u8]) -> SegmentSeal {
        SegmentSeal::new(LedgerFileIdentity {
            path: "payload/00000000.bin".into(),
            length: bytes.len() as u64,
            sha256: crate::source::digest(bytes),
            chunk_root: None,
        })
    }

    #[test]
    fn verified_reopens_skip_payload_io_and_check_edits_and_replacements() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("segment");
        fs::write(&path, b"same")?;
        let original = File::open(&path)?;
        let seal = seal(b"same");
        let settled = SystemTime::now() + Duration::from_secs(3);
        seal.verify(&original, &original.metadata()?, settled)?;

        // A write-only descriptor makes any attempted payload read fail.
        let reopened = File::options().write(true).open(&path)?;
        seal.verify(&reopened, &reopened.metadata()?, settled)?;

        fs::write(&path, b"edit")?;
        reopened.set_modified(SystemTime::UNIX_EPOCH)?;
        let error = seal
            .verify(&original, &original.metadata()?, settled)
            .unwrap_err();
        assert!(error.to_string().contains("sealed payload changed"));

        let replacement = dir.path().join("replacement");
        fs::write(&replacement, b"oops")?;
        fs::rename(replacement, &path)?;
        let different = File::open(&path)?;
        let error = seal
            .verify(&different, &different.metadata()?, settled)
            .unwrap_err();
        assert!(error.to_string().contains("sealed payload changed"));
        Ok(())
    }

    #[test]
    fn a_check_on_a_fresh_stamp_cannot_be_reused_when_the_file_ages() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("segment");
        fs::write(&path, b"data")?;
        let file = File::open(&path)?;
        let seal = seal(b"data");
        let metadata = file.metadata()?;
        seal.verify(&file, &metadata, SystemTime::UNIX_EPOCH)?;
        let settled = SystemTime::now() + Duration::from_secs(3);
        let write_only = File::options().write(true).open(path)?;
        assert!(
            seal.verify(&write_only, &write_only.metadata()?, settled)
                .is_err()
        );
        seal.verify(&file, &metadata, settled)?;
        seal.verify(&write_only, &write_only.metadata()?, settled)?;
        Ok(())
    }
}
