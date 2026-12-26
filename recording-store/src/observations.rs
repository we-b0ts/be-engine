//! Stream bounded Source observations and verify the seal before using the result.
pub mod generated;
#[cfg(test)]
mod tests;
mod writer;
pub use writer::{ObservationFiles, ObservationWriter};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{BufRead, BufReader, Read},
    path::Path,
};
use traffic_model::{
    observation::source::{MAX_FRAME_BYTES, Row, Stream},
    recording::LedgerFileIdentity,
};

/// Task and cache planning needs to inspect the generated log only when
/// checking a task correction against all observed Case scopes.
pub fn visit_activity(
    recording_root: &Path,
    include_generated: bool,
    mut visit: impl FnMut(Row) -> Result<()>,
) -> Result<()> {
    let streams = if include_generated {
        &Stream::ALL[..]
    } else {
        &[Stream::Activity][..]
    };
    visit_with(recording_root, None, streams, |_, row| visit(row)).map(|_| ())
}

fn visit_with(
    recording_root: &Path,
    ownership: Option<&crate::session::ownership::OwnershipOverrides>,
    streams: &[Stream],
    mut visit: impl FnMut(uuid::Uuid, Row) -> Result<()>,
) -> Result<uuid::Uuid> {
    let (root, manifest) = crate::source::recording::manifest(recording_root)?;
    if let Some(plan) = ownership {
        plan.require_recording(&manifest)?;
    }
    // Observation capture creates both logs even if one has zero rows.
    // A single old mixed log must never silently drop generated obligations.
    let [activity, generated] = Stream::ALL.map(|stream| {
        manifest
            .files
            .iter()
            .find(|file| file.path == stream.name())
    });
    match (activity, generated) {
        (None, None) => {
            for stream in Stream::ALL {
                ensure!(
                    !root.join(stream.name()).try_exists()?,
                    "Source observations are not sealed"
                );
            }
        }
        (Some(activity), Some(generated)) => {
            for &stream in streams {
                let identity = match stream {
                    Stream::Activity => activity,
                    Stream::Generated => generated,
                };
                read_log(&root, stream, identity, |row| {
                    visit(manifest.run_epoch, row)
                })?;
            }
        }
        _ => anyhow::bail!(
            "Source recording requires separate sealed activity and generated input logs; record again"
        ),
    }
    Ok(manifest.run_epoch)
}

fn read_log(
    root: &Path,
    stream: Stream,
    identity: &LedgerFileIdentity,
    mut visit: impl FnMut(Row) -> Result<()>,
) -> Result<()> {
    let file = File::open(root.join(stream.name()))
        .with_context(|| format!("open sealed {}", stream.name()))?;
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
        ensure!(
            row.event.stream() == stream,
            "Source observation {} is in the wrong log",
            row.sequence
        );
        previous = row.sequence;
        visit(row)?;
    }
    ensure!(
        identity.length == bytes && identity.sha256 == format!("{:x}", hash.finalize()),
        "Source observations no longer match the sealed recording"
    );
    Ok(())
}
