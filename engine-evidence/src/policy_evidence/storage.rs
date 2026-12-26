//! Bounded traffic chunks in sealed segments. A segment limit rotates storage;
//! it never drops an observation or truncates a value.
use super::v2::{BlobEnvelope, BlobRef};
use super::*;
use ring::digest::{Context as Sha256Context, SHA256};
use std::{
    collections::BTreeMap,
    fmt,
    fs::{File, OpenOptions},
    io::{BufWriter, Read, Seek, SeekFrom, Write},
};

pub(super) const CHUNK_BYTES: usize = 1024 * 1024;
const SEGMENT_BYTES: u64 = 64 * 1024 * 1024;
const WRITE_BUFFER_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Chunk {
    pub artifact: String,
    pub offset: u64,
    pub length: u64,
    pub sha256: String,
    pub plaintext_bytes: usize,
    pub id: String,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Segment {
    pub artifact: String,
    pub length: u64,
    pub sha256: String,
}
pub(super) struct Writer {
    path: PathBuf,
    file: BufWriter<File>,
    bytes: u64,
    hash: Sha256Context,
    sealed: Vec<Segment>,
    limit: u64,
    frame: Vec<u8>,
}

impl fmt::Debug for Writer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Writer")
            .field("path", &self.path)
            .field("bytes", &self.bytes)
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

fn open(path: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    Ok(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?)
}
pub(super) fn file_digest(path: &Path, size: u64) -> Result<String> {
    let mut input = File::open(path)?.take(
        size.checked_add(1)
            .context("policy artifact length overflow")?,
    );
    let mut hash = Sha256Context::new(&SHA256);
    let mut bytes = [0; 64 * 1024];
    loop {
        let n = input.read(&mut bytes)?;
        if n == 0 {
            break;
        }
        hash.update(&bytes[..n]);
    }
    ensure!(
        input.limit() == 1,
        "policy artifact size changed while reading"
    );
    Ok(format_digest(hash.finish()))
}
impl Writer {
    pub(super) fn new(path: PathBuf, file: File) -> Self {
        Self {
            path,
            file: BufWriter::with_capacity(WRITE_BUFFER_BYTES, file),
            bytes: 0,
            hash: Sha256Context::new(&SHA256),
            sealed: vec![],
            limit: SEGMENT_BYTES,
            frame: Vec::new(),
        }
    }
    fn name(&self) -> String {
        if self.sealed.is_empty() {
            self.path.file_name().unwrap().to_string_lossy().into()
        } else {
            format!(
                "{}.part-{:04}.jsonl",
                self.path.file_stem().unwrap().to_string_lossy(),
                self.sealed.len()
            )
        }
    }
    fn segment(&self) -> Segment {
        Segment {
            artifact: self.name(),
            length: self.bytes,
            sha256: format_digest(self.hash.clone().finish()),
        }
    }
    pub(super) fn first_digest(&self) -> String {
        self.sealed.first().map_or_else(
            || format_digest(self.hash.clone().finish()),
            |first| first.sha256.clone(),
        )
    }

    pub(super) fn segments(&self) -> Vec<Segment> {
        let mut segments = self.sealed.clone();
        segments.push(self.segment());
        segments
    }
    pub(super) fn flush(&mut self) -> Result<()> {
        self.file.flush()?;
        Ok(())
    }

    pub(super) fn write(
        &mut self,
        context: &Path,
        payload: &[u8],
        payload_id: &str,
        headers: &[crate::request_headers::evidence::HeaderValueRange],
    ) -> Result<BlobRef> {
        let mut chunks = Vec::new();
        // Empty payloads still have one authenticated physical chunk.
        for (index, chunk) in payload
            .chunks(CHUNK_BYTES)
            .chain(if payload.is_empty() {
                Some(&[][..])
            } else {
                None
            })
            .enumerate()
        {
            let id = if chunk.len() == payload.len() {
                payload_id.to_owned()
            } else {
                digest(chunk)
            };
            super::payload::encode_blob(
                &mut self.frame,
                &id,
                chunk,
                index * CHUNK_BYTES,
                headers,
                context,
            )?;
            let length = self.frame.len() as u64;
            if self.bytes + length > self.limit {
                self.flush()?;
                self.sealed.push(self.segment());
                let file = open(&self.path.with_file_name(self.name()))?;
                self.file = BufWriter::with_capacity(WRITE_BUFFER_BYTES, file);
                self.bytes = 0;
                self.hash = Sha256Context::new(&SHA256);
            }
            chunks.push(Chunk {
                artifact: self.name(),
                offset: self.bytes,
                length,
                sha256: digest(&self.frame),
                plaintext_bytes: chunk.len(),
                id,
            });
            self.file.write_all(&self.frame)?;
            self.hash.update(&self.frame);
            self.bytes += length;
        }
        Ok(BlobRef {
            id: payload_id.to_owned(),
            offset: 0,
            length: chunks.iter().map(|c| c.length).sum(),
            sha256: digest(&serde_json::to_vec(&chunks)?),
            plaintext_bytes: payload.len(),
            source: None,
            chunks,
        })
    }
    #[allow(dead_code)]
    #[cfg(test)]
    pub(super) fn fail_writes(&mut self) -> Result<()> {
        self.flush()?;
        self.file = BufWriter::with_capacity(0, File::open(&self.path)?);
        Ok(())
    }
    #[cfg(test)]
    pub(super) fn segment_limit(&mut self, limit: u64) {
        self.limit = limit;
    }
}

pub(super) fn verify_files(
    report: &Path,
    manifest: &WitnessManifest,
    graph: &ObservationGraph,
) -> Result<()> {
    ensure!(
        !graph.segments.is_empty()
            && graph.segments[0].artifact == manifest.artifact
            && graph.segments[0].sha256 == manifest.sha256,
        "policy segment inventory missing"
    );
    for segment in &graph.segments {
        let path = named_path(report, &segment.artifact)?;
        let meta = std::fs::symlink_metadata(&path)?;
        ensure!(
            meta.is_file()
                && !meta.file_type().is_symlink()
                && meta.len() == segment.length
                && meta.len() <= SEGMENT_BYTES,
            "invalid policy segment"
        );
        ensure!(
            file_digest(&path, segment.length)? == segment.sha256,
            "policy segment changed after publication"
        );
    }
    if let Some(catalog) = manifest.catalog() {
        catalog.validate_sources()?;
    } else {
        source::RecordIndex::new(graph)?.validate(graph)?;
    }
    Ok(())
}

/// File contents and Source stamps are checked separately on every open.
/// This index is immutable only in a successfully authenticated catalog.
pub(super) fn validate_index(graph: &ObservationGraph) -> Result<()> {
    let mut offsets = BTreeMap::new();
    for segment in &graph.segments {
        ensure!(
            offsets.insert(segment.artifact.as_str(), 0u64).is_none(),
            "duplicate policy segment"
        );
    }
    let mut ids = std::collections::BTreeSet::new();
    for blob in &graph.blobs {
        ensure!(
            ids.insert((&blob.id, blob.source.is_some())),
            "duplicate policy payload"
        );
        if blob.source.is_some() {
            ensure!(
                blob.chunks.is_empty() && blob.length == 0 && blob.offset == 0,
                "referenced Source evidence changed"
            );
            continue;
        }
        ensure!(
            !blob.chunks.is_empty()
                && blob.sha256 == digest(&serde_json::to_vec(&blob.chunks)?)
                && blob.length == blob.chunks.iter().map(|c| c.length).sum::<u64>()
                && blob.plaintext_bytes
                    == blob.chunks.iter().map(|c| c.plaintext_bytes).sum::<usize>(),
            "incomplete policy chunk inventory"
        );
        for chunk in &blob.chunks {
            let offset = offsets
                .get_mut(chunk.artifact.as_str())
                .context("policy chunk segment missing")?;
            ensure!(
                chunk.offset == *offset
                    && chunk.length <= 2 * CHUNK_BYTES as u64
                    && chunk.plaintext_bytes <= CHUNK_BYTES,
                "invalid policy chunk range"
            );
            *offset = offset
                .checked_add(chunk.length)
                .context("policy chunk range overflow")?;
        }
    }
    ensure!(
        graph
            .segments
            .iter()
            .all(|s| offsets[&s.artifact.as_str()] == s.length),
        "policy segment contains unowned data"
    );
    Ok(())
}

pub(super) fn read(path: &Path, session: &str, blob: &BlobRef, context: &Path) -> Result<Vec<u8>> {
    ensure!(
        blob.sha256 == digest(&serde_json::to_vec(&blob.chunks)?),
        "policy chunk inventory changed"
    );
    let mut payload = Vec::new();
    for chunk in &blob.chunks {
        ensure!(
            chunk.length <= 2 * CHUNK_BYTES as u64 && chunk.plaintext_bytes <= CHUNK_BYTES,
            "policy chunk exceeds bound"
        );
        let mut input = File::open(named_path(path, &chunk.artifact)?)?;
        input.seek(SeekFrom::Start(chunk.offset))?;
        let mut bytes = vec![0; usize::try_from(chunk.length)?];
        input.read_exact(&mut bytes)?;
        ensure!(digest(&bytes) == chunk.sha256, "policy chunk changed");
        let envelope: BlobEnvelope = serde_json::from_slice(&bytes)?;
        ensure!(envelope.id == chunk.id, "policy chunk identity changed");
        let bytes = envelope
            .payload
            .read(context, &super::v2::blob_label(session, &chunk.id))?;
        ensure!(
            bytes.len() == chunk.plaintext_bytes && digest(&bytes) == chunk.id,
            "policy chunk plaintext changed"
        );
        payload.extend(bytes);
    }
    ensure!(
        payload.len() == blob.plaintext_bytes && digest(&payload) == blob.id,
        "policy payload coverage changed"
    );
    Ok(payload)
}
pub(super) fn named_path(report: &Path, artifact: &str) -> Result<PathBuf> {
    let manifest = WitnessManifest {
        version: 2,
        artifact: artifact.into(),
        sha256: String::new(),
        observed: 0,
        recorded: 0,
        omitted: 0,
        complete: false,
        sealed: false,
        witnesses: vec![],
        observations: None,
        ..Default::default()
    };
    super::artifact_path(report, &manifest)
}
pub(super) fn stage(source: &Path, destination: &Path, segments: &[Segment]) -> Result<()> {
    for segment in segments {
        let src = named_path(source, &segment.artifact)?;
        let dst = named_path(destination, &segment.artifact)?;
        stage_file(&src, &dst, Some(segment.length))?;
    }
    Ok(())
}

pub(super) fn stage_file(source: &Path, destination: &Path, length: Option<u64>) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let size = regular_file_len(source)?;
    ensure!(
        length.is_none_or(|length| length == size),
        "policy artifact size changed before publication"
    );
    if source != destination {
        if destination.exists() {
            ensure!(
                regular_file_len(destination)? == size,
                "policy artifact publication collision"
            );
        } else {
            ensure!(
                std::fs::copy(source, destination)? == size,
                "policy artifact size changed during publication"
            );
        }
        std::fs::set_permissions(destination, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

pub(super) fn regular_file_len(path: &Path) -> Result<u64> {
    let metadata = std::fs::symlink_metadata(path)?;
    ensure!(metadata.is_file(), "policy artifact must be a regular file");
    Ok(metadata.len())
}
