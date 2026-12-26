//! Authenticate the complete compact graph before offline pair evaluation.
use super::*;
use std::io::{Read, Seek, SeekFrom};

pub(in crate::policy_evidence) fn verify(
    report: &Path,
    manifest: &WitnessManifest,
) -> Result<PathBuf> {
    manifest.load_graph(report)?;
    let graph = manifest
        .graph()
        .context("policy observation graph is missing")?;
    let report_value = report::ReplayBinding::read(report)?;
    if let Some(binding) = &graph.replay {
        let report = report_value
            .as_ref()
            .context("bound policy observations require their original Replay report")?;
        ensure!(
            report.session_id.as_deref() == Some(binding.session_id.as_str())
                && report.fingerprint() == Some(binding.policy_fingerprint.as_str()),
            "policy observation inventory belongs to another Replay session or policy"
        );
        for target in &graph.targets {
            if let Some(owner) = &target.metadata.run_owner {
                target.metadata.validate()?;
                ensure!(
                    owner.session_id == binding.session_id,
                    "Target Run observation belongs to another session"
                );
                continue;
            }
            let clock = report.cases.clock(&target.metadata.case_id)?;
            ensure!(
                target_case_clock_matches(target.metadata.surface, &target.metadata.clocks, clock),
                "Target observation Case clock differs from the Replay report"
            );
        }
    } else {
        ensure!(
            report_value
                .as_ref()
                .is_none_or(|report| report.session_id.is_none()),
            "unbound observations cannot authorize a production Replay report"
        );
    }
    ensure!(
        manifest.sealed
            && manifest.complete
            && manifest.omitted == 0
            && manifest.observed == manifest.recorded
            && manifest.recorded == graph.sources.len() + graph.targets.len()
            && manifest.witnesses.is_empty(),
        "policy payload coverage is incomplete; run fresh genuine Replay before planning"
    );
    let path = artifact_path(report, manifest)?;
    if !graph.segments.is_empty() {
        super::super::storage::verify_files(report, manifest, graph)?;
    } else {
        let metadata = std::fs::symlink_metadata(&path)?;
        ensure!(
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.len() <= 64 * 1024 * 1024,
            "policy observation artifact must be a bounded regular file"
        );
        let bytes = std::fs::read(&path)?;
        ensure!(
            digest(&bytes) == manifest.sha256,
            "policy observation artifact changed after publication"
        );
        let mut offset = 0_u64;
        let mut ids = BTreeSet::new();
        for blob in &graph.blobs {
            if let Some(source) = &blob.source {
                ensure!(
                    blob.length == 0 && blob.offset == 0 && ids.insert((blob.id.clone(), true)),
                    "invalid or duplicate Source payload reference"
                );
                source.record.validate()?;
                continue;
            }
            ensure!(
                blob.offset == offset
                    && blob.length <= 2 * 1024 * 1024
                    && blob.plaintext_bytes <= 1024 * 1024
                    && ids.insert((blob.id.clone(), false)),
                "policy payload index is incomplete or duplicated"
            );
            offset = offset
                .checked_add(blob.length)
                .context("policy payload index overflow")?;
        }
        ensure!(
            offset == u64::try_from(bytes.len())?,
            "policy payload index does not cover the complete artifact"
        );
    }
    if graph.sources.is_empty() && graph.targets.is_empty() && graph.key_envelope.is_empty() {
        ensure!(
            graph.payload_bytes == 0
                && graph.blobs.is_empty()
                && graph.associations.is_empty()
                && graph.groups.is_empty(),
            "empty policy inventory has references"
        );
        if !graph.segments.is_empty() {
            super::super::storage::validate_index(graph)?;
        }
        return Ok(path);
    }
    // Published reports may live outside .traffic-e2e/local. Their immutable
    // case directories retain the existing managed-key resolution context.
    let context = report_value
        .and_then(report::ReplayBinding::key_context)
        .unwrap_or_else(|| report.to_path_buf());
    let key = graph.key(&context)?;
    let mut unsigned = manifest.clone();
    let authentication = if manifest.version == 4 {
        unsigned.authentication.clear();
        &manifest.authentication
    } else {
        unsigned
            .observations
            .as_mut()
            .context("missing inline observation graph")?
            .authentication
            .clear();
        &graph.authentication
    };
    authenticate(&key, "manifest", &unsigned, authentication)?;
    if let Some(catalog) = manifest.catalog() {
        catalog.authenticate(&key)?;
    } else {
        graph.validate(&key)?;
    }
    Ok(path)
}

pub(in crate::policy_evidence) fn read(
    path: &Path,
    witness: &WitnessRef,
    proof: &PairProof,
    key_context: &Path,
) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    let pair = proof.authenticate(key_context)?;
    pair.check(witness)?;
    let target = pair
        .target
        .map(|(_, blob)| read_blob(path, pair.session_id, blob, key_context))
        .transpose()?;
    Ok((
        read_blob(path, pair.session_id, pair.source_blob, key_context)?,
        target,
    ))
}

pub fn read_target(
    path: &Path,
    manifest: &WitnessManifest,
    index: usize,
    context: &Path,
) -> Result<Vec<u8>> {
    let graph = manifest.graph().context("missing observation graph")?;
    let target = graph
        .targets
        .get(index)
        .context("Target observation is missing")?;
    target.metadata.validate()?;
    ensure!(
        target.metadata.run_owner.as_ref().is_none_or(|owner| graph
            .replay
            .as_ref()
            .is_some_and(|binding| owner.session_id == binding.session_id)),
        "Target Run observation belongs to another session"
    );
    let blob = graph
        .blobs
        .get(target.blob)
        .context("Target payload is missing")?;
    let key = graph.key(context)?;
    if !manifest
        .catalog()
        .map(|catalog| catalog.verified_for(&key))
        .transpose()?
        .unwrap_or(false)
    {
        authenticate(
            &key,
            "target",
            &(&graph.session_id, &target.id, &target.metadata, blob),
            &target.authentication,
        )?;
    }
    read_blob(path, &graph.session_id, blob, context)
}

fn read_blob(path: &Path, session_id: &str, blob: &BlobRef, context: &Path) -> Result<Vec<u8>> {
    if let Some(source) = &blob.source {
        let payload = source.read(context)?;
        ensure!(
            payload.len() == blob.plaintext_bytes && digest(&payload) == blob.id,
            "referenced Source envelope differs from authenticated Replay evidence"
        );
        return Ok(payload);
    }
    if !blob.chunks.is_empty() {
        return super::super::storage::read(path, session_id, blob, context);
    }
    ensure!(
        blob.length <= 2 * 1024 * 1024 && blob.plaintext_bytes <= 1024 * 1024,
        "policy payload exceeds supported bound"
    );
    let mut file = std::fs::File::open(path)?;
    file.seek(SeekFrom::Start(blob.offset))?;
    let mut bytes = vec![0; usize::try_from(blob.length)?];
    file.read_exact(&mut bytes)?;
    ensure!(
        digest(&bytes) == blob.sha256,
        "protected policy payload changed"
    );
    let envelope: BlobEnvelope = serde_json::from_slice(&bytes)?;
    ensure!(
        envelope.id == blob.id,
        "protected policy payload identity changed"
    );
    let payload = envelope
        .payload
        .read(context, &blob_label(session_id, &blob.id))?;
    ensure!(
        payload.len() == blob.plaintext_bytes && digest(&payload) == blob.id,
        "policy payload plaintext fingerprint differs"
    );
    Ok(payload)
}
