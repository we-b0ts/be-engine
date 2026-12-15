//! Stream bounded Source observations and verify the seal before using the result.
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{BufRead, BufReader, ErrorKind, Read},
    path::Path,
};
use traffic_model::observation::{
    RequestObservation,
    local_cache::{LocalCacheEvent, SOURCE_OBSERVATIONS},
};
use uuid::Uuid;
const MAX_FRAME_BYTES: usize = 4096;

#[derive(Deserialize)]
pub struct Row<'a> {
    pub sequence: u64,
    pub received_offset_micros: Option<u64>,
    #[serde(borrow)]
    pub event: Observation<'a>,
}

#[derive(Deserialize)]
pub struct Observation<'a> {
    #[serde(borrow)]
    pub kind: Option<&'a str>,
    #[serde(borrow)]
    pub phase: Option<&'a str>,
    pub context: RequestObservation,
    pub generated_value: Option<traffic_model::observation::generated::Sample>,
    pub local_cache: Option<LocalCacheEvent>,
    pub task_path: Option<String>,
    pub parent_task_id: Option<Uuid>,
}

pub fn visit(recording_root: &Path, mut visit: impl FnMut(Row<'_>) -> Result<()>) -> Result<()> {
    let (root, manifest) = crate::source::recording::manifest(recording_root)?;
    let identity = manifest
        .files
        .iter()
        .find(|file| file.path == SOURCE_OBSERVATIONS);
    let file = match File::open(root.join(SOURCE_OBSERVATIONS)) {
        Ok(file) => file,
        Err(error) if identity.is_none() && error.kind() == ErrorKind::NotFound => {
            return Ok(());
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
        let row: Row<'_> = serde_json::from_slice(&line).context("decode Source observation")?;
        ensure!(
            row.sequence > previous,
            "Source observations are out of order"
        );
        previous = row.sequence;
        visit(row)?;
    }
    if let Some(identity) = identity {
        ensure!(
            identity.length == bytes && identity.sha256 == format!("{:x}", hash.finalize()),
            "Source observations no longer match the sealed recording"
        );
    } else {
        ensure!(bytes == 0, "Source observations are not sealed");
    }
    Ok(())
}
