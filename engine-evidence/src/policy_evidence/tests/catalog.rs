//! A successful authentication covers exactly one immutable catalog and key.
//! The public manifest, report, selected witness and files remain untrusted.
use super::*;
use serde_json::json;
use std::fs;

fn fixture() -> Result<(tempfile::TempDir, PathBuf, WitnessManifest)> {
    let (temp, artifacts, _unused, mut metadata) = setup();
    fs::write(
        artifacts.join("replay.json"),
        serde_json::to_vec(&json!({
            "session_id":"replay", "replay_policy":{"fingerprint":"policy"},
            "cases":[{"case_id":"case","case_dir":artifacts,"target_request_started_at":null}]
        }))?,
    )?;
    let store = WitnessStore::new_bound(&artifacts, "replay", "policy")?;
    store.record_target(
        "actual",
        TargetMetadata::from_pair(&metadata),
        &artifacts,
        b"target",
    )?;
    for sequence in 1..=3 {
        metadata.source.sequence = Some(sequence);
        store.associate(&metadata, "actual", &artifacts, Some(&[sequence as u8]))?;
    }
    let wire = serde_json::to_vec(&store.sealed_manifest()?)?;
    Ok((temp, artifacts, serde_json::from_slice(&wire)?))
}

#[test]
fn verified_catalog_reuses_only_immutable_signatures() -> Result<()> {
    let (_temp, dir, manifest) = fixture()?;
    let report = dir.join("replay.json");
    manifest.load_graph(&report)?;
    v2::tests::reset();
    let before = manifest
        .witness_entries()?
        .next()
        .unwrap()?
        .expand()?
        .into_owned();
    let path = artifact_path(&report, &manifest)?;
    read(&path, &before, &dir)?;
    // A successful isolated read does not authenticate the complete catalog.
    assert_eq!(v2::tests::verifications(), (0, 3));
    v2::tests::reset();
    assert_eq!(path, verify(&report, &manifest)?);
    assert_eq!(v2::tests::verifications(), (1, 5));
    let cloned = manifest.clone();
    verify(&report, &cloned)?;
    assert_eq!(v2::tests::verifications(), (2, 5));
    let entries = cloned.witnesses()?;
    assert_eq!(entries.len(), 6);
    for (i, pair) in entries.iter().enumerate() {
        let (source, target) = read(&path, pair, &dir)?;
        assert_eq!(source, [(i % 3 + 1) as u8]);
        assert_eq!(target.as_deref(), (i < 3).then_some(&b"target"[..]));
    }
    assert_eq!(read_target(&path, &manifest, 0, &dir)?, b"target");
    assert_eq!(v2::tests::verifications(), (2, 5));
    // A previously issued standalone proof remains independently checked.
    read(&path, &before, &dir)?;
    assert_eq!(v2::tests::verifications(), (2, 8));
    Ok(())
}

#[test]
fn warm_catalog_rechecks_authority_and_mutable_fields() -> Result<()> {
    let (_temp, dir, manifest) = fixture()?;
    let report = dir.join("replay.json");
    let path = verify(&report, &manifest)?;
    let pair = manifest.witnesses()?.remove(0);
    let mut forged = pair.clone();
    forged.target_observation_id = None;
    assert!(read(&path, &forged, &dir).is_err());
    let mut forged = pair.clone();
    forged.metadata.source.sequence = Some(2);
    assert!(read(&path, &forged, &dir).is_err());
    let mut cloned = manifest.clone();
    cloned.authentication.clear();
    assert!(verify(&report, &cloned).is_err());
    let mut cloned = manifest.clone();
    cloned.version = 3;
    assert!(verify(&report, &cloned).is_err());
    let mut cloned = manifest.clone();
    cloned.graph_artifact.as_mut().unwrap().sha256.clear();
    assert!(verify(&report, &cloned).is_err());
    let (other, different_dir, _other_store, _) = setup();
    if std::env::var_os(crate::request_headers::ENCRYPTION_KEY_ENV).is_none() {
        assert!(read(&path, &pair, &different_dir).is_err());
        assert!(read_target(&path, &manifest, 0, &different_dir).is_err());
    }
    let original = fs::read(&report)?;
    for (pointer, value) in [
        (
            "/cases/0/target_request_started_at",
            json!("2026-01-01T00:00:00Z"),
        ),
        ("/session_id", json!("another")),
        ("/replay_policy/fingerprint", json!("other")),
        ("/cases/0/case_dir", json!(different_dir)),
    ] {
        if pointer.ends_with("case_dir")
            && std::env::var_os(crate::request_headers::ENCRYPTION_KEY_ENV).is_some()
        {
            continue;
        }
        let mut altered: serde_json::Value = serde_json::from_slice(&original)?;
        *altered.pointer_mut(pointer).unwrap() = value;
        fs::write(&report, serde_json::to_vec(&altered)?)?;
        assert!(verify(&report, &manifest).is_err(), "{pointer}");
    }
    drop(other);
    fs::write(&report, original)?;
    for file in [
        &path,
        &dir.join(&manifest.graph_artifact.as_ref().unwrap().artifact),
    ] {
        let mut bytes = fs::read(file)?;
        bytes[0] ^= 1;
        fs::write(file, &bytes)?;
        assert!(verify(&report, &manifest).is_err());
        bytes[0] ^= 1;
        fs::write(file, bytes)?;
    }
    verify(&report, &manifest)?;
    Ok(())
}

#[test]
fn failed_manifest_cannot_authorize_later_pair_reads() -> Result<()> {
    let (_temp, dir, mut manifest) = fixture()?;
    let report = dir.join("replay.json");
    let signature = std::mem::take(&mut manifest.authentication);
    assert!(verify(&report, &manifest).is_err());
    v2::tests::reset();
    let pair = manifest.witnesses()?.remove(0);
    read(&artifact_path(&report, &manifest)?, &pair, &dir)?;
    assert_eq!(v2::tests::verifications(), (0, 3));
    manifest.authentication = signature;
    verify(&report, &manifest)?;
    assert_eq!(v2::tests::verifications(), (1, 8));
    Ok(())
}

#[test]
fn new_digest_cannot_relabel_an_already_loaded_graph() -> Result<()> {
    let (_temp, dir, mut manifest) = fixture()?;
    let report = dir.join("replay.json");
    verify(&report, &manifest)?;
    let artifact = manifest.graph_artifact.as_mut().unwrap();
    let file = dir.join(&artifact.artifact);
    let mut bytes = fs::read(&file)?;
    // Reformatting preserves graph values, but this manifest instance may
    // share only the exact published bytes, including through a clone.
    bytes.push(b'\n');
    fs::write(file, &bytes)?;
    artifact.sha256 = digest(&bytes);
    assert!(manifest.graph().is_none());
    assert!(manifest.load_graph(&report).is_err());
    assert!(manifest.witness_entries().is_err());
    let fresh: WitnessManifest = serde_json::from_slice(&serde_json::to_vec(&manifest)?)?;
    fresh.load_graph(&report)?;
    assert!(verify(&report, &fresh).is_err());
    Ok(())
}

#[test]
fn inline_mutation_never_uses_a_verified_external_directory() -> Result<()> {
    let (_temp, dir, mut manifest) = fixture()?;
    let report = dir.join("replay.json");
    verify(&report, &manifest)?;
    let mut graph = manifest.graph().unwrap().clone();
    graph.sources[0].metadata.source.sequence = Some(99);
    manifest.version = 3;
    manifest.observations = Some(graph);
    let pair = manifest.witnesses()?.remove(0);
    assert!(read(&artifact_path(&report, &manifest)?, &pair, &dir).is_err());
    Ok(())
}

#[test]
fn candidate_windows_keep_exact_offsets_across_group_and_source_boundaries() -> Result<()> {
    let (_temp, dir, manifest) = fixture()?;
    verify(&dir.join("replay.json"), &manifest)?;
    let mut graph = manifest.graph().unwrap().clone();
    let mut single = graph.groups[0].clone();
    single.sources.truncate(1);
    graph.groups.insert(0, single);
    graph.groups.push(v2::CandidateGroup {
        target: 0,
        sources: Vec::new(),
        authentication: String::new(),
    });
    graph.associations.push(v2::CandidateAssociation {
        source: 2,
        target: 0,
        authentication: String::new(),
    });
    // Exercise iteration over mixed shapes independently of catalog validation.
    let mixed = WitnessManifest {
        version: 3,
        observations: Some(graph),
        ..Default::default()
    };
    for manifest in [&manifest, &mixed] {
        let info = |entry: Result<WitnessEntry<'_>>| {
            let entry = entry.unwrap();
            (entry.metadata().source.sequence, entry.has_target())
        };
        let expected = manifest.witness_entries()?.map(info).collect::<Vec<_>>();
        for start in 0..=expected.len() + 1 {
            for step in 0..=expected.len() + 1 {
                let mut entries = manifest.witness_entries()?;
                assert_eq!(entries.nth(start).map(info), expected.get(start).copied());
                let index = start + 1 + step;
                assert_eq!(entries.nth(step).map(info), expected.get(index).copied());
                assert_eq!(entries.next().map(info), expected.get(index + 1).copied());
            }
        }
        let mut entries = manifest.witness_entries()?;
        assert!(entries.nth(usize::MAX).is_none() && entries.next().is_none());
    }
    Ok(())
}
