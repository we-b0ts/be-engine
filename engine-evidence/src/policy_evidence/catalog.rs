//! A sealed private observation directory, separate from the bounded public
//! manifest. Its content digest is authenticated by the session signing key.
use super::limits::MAX_CATALOG_BYTES;
use super::*;
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    sync::{Arc, OnceLock},
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphArtifact {
    pub artifact: String,
    pub sha256: String,
}

/// Only the byte-identical external directory can share verification. Inline
/// graphs and all fields of the public manifest remain mutable by their owner.
pub(super) struct Catalog {
    sha256: String,
    pub(super) graph: ObservationGraph,
    records: source::RecordIndex,
    verified: OnceLock<[u8; 32]>,
}

impl std::fmt::Debug for Catalog {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Catalog")
            .field("sha256", &self.sha256)
            .finish_non_exhaustive()
    }
}

impl PartialEq for Catalog {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other) || (self.sha256 == other.sha256 && self.graph == other.graph)
    }
}

impl Catalog {
    pub(super) fn validate_sources(&self) -> Result<()> {
        self.records.validate(&self.graph)
    }

    pub(super) fn verified(&self) -> bool {
        self.verified.get().is_some()
    }

    pub(super) fn verified_for(&self, key: &[u8]) -> Result<bool> {
        let Some(expected) = self.verified.get() else {
            return Ok(false);
        };
        ensure!(
            *expected == <[u8; 32]>::from(Sha256::digest(key)),
            "observation signing key differs from the verified directory"
        );
        Ok(true)
    }

    /// Call after verifying the current manifest and resolving its managed key.
    /// Never retain the key or cache errors. Concurrent readers can publish
    /// only an equivalent successful verification of this immutable graph.
    pub(super) fn authenticate(&self, key: &[u8]) -> Result<()> {
        if !self.verified_for(key)? {
            self.graph.validate(key)?;
            if self.verified.set(Sha256::digest(key).into()).is_err() {
                self.verified_for(key)?;
            }
        }
        Ok(())
    }
}

impl WitnessManifest {
    pub(super) fn catalog(&self) -> Option<&Arc<Catalog>> {
        if self.version != 4 || self.observations.is_some() {
            return None;
        }
        let reference = self.graph_artifact.as_ref()?;
        self.graph_cache
            .get()
            .filter(|cached| cached.sha256 == reference.sha256)
    }

    pub fn graph(&self) -> Option<&ObservationGraph> {
        match self.version {
            2 | 3 => self.observations.as_ref(),
            4 => self.catalog().map(|catalog| &catalog.graph),
            _ => None,
        }
    }

    pub(super) fn externalize(
        &mut self,
        base: &Path,
        key: &[u8],
        graph: &mut ObservationGraph,
    ) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        ensure!(
            graph.authentication.is_empty() && self.graph_cache.get().is_none(),
            "observation directory was already published"
        );
        let records = source::RecordIndex::new(graph)?;
        records.validate(graph)?;
        let bytes = serde_json::to_vec(graph)?;
        ensure!(
            bytes.len() as u64 <= MAX_CATALOG_BYTES,
            "policy observation directory exceeds its metadata budget"
        );
        let artifact = format!(
            "{}-graph.jsonl",
            base.file_stem().unwrap().to_string_lossy()
        );
        let path = base.with_file_name(&artifact);
        let sha256 = digest(&bytes);
        if path.exists() {
            ensure!(
                storage::file_digest(&path, catalog_size(&path)?)? == sha256,
                "policy observation directory changed before sealing"
            );
        } else {
            let temp = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)?;
            file.write_all(&bytes)?;
            drop(file);
            std::fs::rename(temp, &path)?;
        }
        self.version = 4;
        self.graph_artifact = Some(GraphArtifact {
            artifact,
            sha256: sha256.clone(),
        });
        if !graph.key_envelope.is_empty() {
            self.authentication = super::v2::manifest_signature(self, key)?;
        }
        // Publication can fail and be retried. Transfer ownership only
        // after all writes and authentication succeeded.
        self.graph_cache
            .set(Arc::new(Catalog {
                sha256,
                graph: std::mem::take(graph),
                records,
                verified: OnceLock::new(),
            }))
            .map_err(|_| anyhow::anyhow!("observation directory was already published"))?;
        Ok(())
    }
    pub fn load_graph(&self, report: &Path) -> Result<()> {
        if self.version != 4 {
            return Ok(());
        }
        ensure!(
            self.observations.is_none(),
            "external observation directory cannot be overridden inline"
        );
        let reference = self
            .graph_artifact
            .as_ref()
            .context("missing policy observation directory reference")?;
        let path = storage::named_path(report, &reference.artifact)?;
        if self.graph_cache.get().is_some() {
            // Digest the actual file, even on cache hits. Do not allocate a
            // second copy of a potentially large catalog or trust timestamps.
            ensure!(
                storage::file_digest(&path, catalog_size(&path)?)? == reference.sha256,
                "policy observation directory changed after publication"
            );
        } else {
            let bytes = read_catalog_bytes(&path)?;
            let sha256 = digest(&bytes);
            ensure!(
                sha256 == reference.sha256,
                "policy observation directory changed after publication"
            );
            let graph: ObservationGraph = serde_json::from_slice(&bytes)?;
            ensure!(
                graph.authentication.is_empty(),
                "external observation directory contains inline authentication"
            );
            let records = source::RecordIndex::new(&graph)?;
            let _ = self.graph_cache.set(Arc::new(Catalog {
                sha256,
                graph,
                records,
                verified: OnceLock::new(),
            }));
        }
        ensure!(
            self.catalog().is_some(),
            "policy observation directory cache belongs to another artifact"
        );
        Ok(())
    }
}

fn catalog_size(path: &Path) -> Result<u64> {
    let size = super::storage::regular_file_len(path)?;
    ensure!(
        size <= MAX_CATALOG_BYTES,
        "policy observation directory exceeds its metadata budget"
    );
    Ok(size)
}

fn read_catalog_bytes(path: &Path) -> Result<Vec<u8>> {
    let size = catalog_size(path)?;
    let mut bytes = Vec::with_capacity(usize::try_from(size + 1)?);
    File::open(path)?.take(size + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == size,
        "policy observation directory size changed"
    );
    Ok(bytes)
}

pub(super) fn stage(source: &Path, destination: &Path, manifest: &WitnessManifest) -> Result<()> {
    #[derive(Deserialize)]
    struct SegmentIndex {
        #[serde(default)]
        segments: Vec<super::storage::Segment>,
    }

    ensure!(
        manifest.observations.is_none(),
        "external observation directory cannot be overridden inline"
    );
    let reference = manifest
        .graph_artifact
        .as_ref()
        .context("missing policy observation directory reference")?;
    let src = super::storage::named_path(source, &reference.artifact)?;
    let dst = super::storage::named_path(destination, &reference.artifact)?;
    let bytes = read_catalog_bytes(&src)?;
    ensure!(
        digest(&bytes) == reference.sha256,
        "policy observation directory changed before publication"
    );
    let index: SegmentIndex = serde_json::from_slice(&bytes)?;
    super::storage::stage(source, destination, &index.segments)?;
    super::storage::stage_file(&src, &dst, Some(bytes.len() as u64))
}
