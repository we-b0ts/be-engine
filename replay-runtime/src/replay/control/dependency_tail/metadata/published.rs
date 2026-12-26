//! Read each published observation once before merging Case obligations.
use super::*;
use crate::recorder::async_api::CompletionSelection;
use std::io::Read;

pub(super) struct Snapshot {
    pub captured: Option<AsyncObservation>,
    pub general: Option<DependencyTailObservation>,
    pub origin: Option<Metadata>,
}

impl Snapshot {
    pub async fn read(directory: &Path) -> Result<Self> {
        let directory = directory.to_owned();
        tokio::task::spawn_blocking(move || {
            let captured = read_capture(&directory)?;
            let general = read_file(&directory.join("dependency-tail-observation.json"))?
                .as_deref()
                .map(serde_json::from_slice)
                .transpose()
                .context("invalid dependency-tail observation metadata")?;
            let origin = read_file(&directory.join("api-origin-observation.json"))?
                .as_deref()
                .map(legacy)
                .transpose()?;
            Ok(Self {
                captured,
                general,
                origin,
            })
        })
        .await
        .context("dependency observation snapshot task failed")?
    }

    pub fn selection(&self) -> Option<CompletionSelection<'_>> {
        let captured = self.captured.as_ref()?;
        Some(CompletionSelection {
            api: captured.api.as_deref()?,
            scenario_index: captured.scenario_index?,
        })
    }
}

pub(super) fn read_capture(directory: &Path) -> Result<Option<AsyncObservation>> {
    read_file(&directory.join("async-api-observation.json"))?
        .as_deref()
        .map(serde_json::from_slice)
        .transpose()
        .context("invalid async API observation metadata")
}

pub(super) fn read_file(path: &Path) -> Result<Option<Vec<u8>>> {
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("failed to inspect dependency observation"),
    };
    ensure!(
        metadata.is_file(),
        "dependency observation is not a regular file"
    );
    ensure!(
        metadata.len() <= MAX_METADATA_BYTES,
        "dependency observation exceeds its metadata bound"
    );
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    std::fs::File::open(path)?
        .take(MAX_METADATA_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("failed to read dependency observation")?;
    ensure!(
        bytes.len() as u64 <= MAX_METADATA_BYTES,
        "dependency observation exceeds its metadata bound"
    );
    Ok(Some(bytes))
}
