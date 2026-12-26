//! Stream bounded Source observations and verify the seal before using the result.
pub mod generated;

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{BufRead, BufReader, ErrorKind, Read},
    path::Path,
};
use traffic_model::observation::source::{MAX_FRAME_BYTES, Row, SOURCE_OBSERVATIONS};

/// Return the run epoch from the seal so callers can resolve Case numbers
/// without reopening the manifest.
pub fn visit(
    recording_root: &Path,
    mut visit: impl FnMut(Row) -> Result<()>,
) -> Result<uuid::Uuid> {
    visit_with(recording_root, None, |_, row| visit(row))
}

fn visit_with(
    recording_root: &Path,
    ownership: Option<&crate::session::ownership::OwnershipOverrides>,
    mut visit: impl FnMut(uuid::Uuid, Row) -> Result<()>,
) -> Result<uuid::Uuid> {
    let (root, manifest) = crate::source::recording::manifest(recording_root)?;
    if let Some(plan) = ownership {
        plan.require_recording(&manifest)?;
    }
    let identity = manifest
        .files
        .iter()
        .find(|file| file.path == SOURCE_OBSERVATIONS);
    let file = match File::open(root.join(SOURCE_OBSERVATIONS)) {
        Ok(file) => file,
        Err(error) if identity.is_none() && error.kind() == ErrorKind::NotFound => {
            return Ok(manifest.run_epoch);
        }
        Err(error) => return Err(error).context("open sealed Source observations"),
    };
    let mut reader = BufReader::new(file);
    let mut hash = Sha256::new();
    let mut bytes = 0_u64;
    let mut line = Vec::new();
    let mut previous = 0;
    loop {
        line.clear();
        if (&mut reader)
            .take(MAX_FRAME_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            break;
        }
        ensure!(
            line.len() <= MAX_FRAME_BYTES && line.ends_with(b"\n"),
            "invalid Source observation frame length"
        );
        hash.update(&line);
        bytes += line.len() as u64;
        let row: Row = serde_json::from_slice(&line).map_err(|err| {
            anyhow::anyhow!(
                "invalid Source observation after {previous} at column {}",
                err.column()
            )
        })?;
        row.event
            .validate_frame()
            .with_context(|| format!("invalid Source observation {}", row.sequence))?;
        ensure!(
            row.sequence > previous,
            "Source observations are out of order"
        );
        previous = row.sequence;
        visit(manifest.run_epoch, row)?;
    }
    if let Some(identity) = identity {
        ensure!(
            identity.length == bytes && identity.sha256 == format!("{:x}", hash.finalize()),
            "Source observations no longer match the sealed recording"
        );
    } else {
        ensure!(bytes == 0, "Source observations are not sealed");
    }
    Ok(manifest.run_epoch)
}
