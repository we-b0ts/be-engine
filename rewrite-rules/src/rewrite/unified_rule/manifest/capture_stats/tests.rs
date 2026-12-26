use super::*;
use crate::rewrite::unified_rule::manifest::ArtifactMethods;
use crate::{
    dependency::observation::{SCOPE_SCHEMA, ScopeIndex, ScopeKind, ScopeRecordLocation},
    rewrite::unified_rule::manifest::Artifact,
};
use std::fs;
use uuid::Uuid;

#[test]
fn recent_evidence_rehashes_and_rejects_same_length_tampering_without_a_time_delay() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("evidence.json");
    fs::write(&path, "original").unwrap();
    let artifact = Artifact::capture(&path).unwrap();
    reset_capture_stats();
    artifact.verify().unwrap();
    artifact.verify().unwrap();
    assert_eq!(capture_stats()[&path], (2, 2 * artifact.length));
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    fs::write(&path, "modified").unwrap();
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(modified))
        .unwrap();
    assert_eq!(fs::metadata(&path).unwrap().len(), artifact.length);
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
    assert!(artifact.verify().is_err());
    assert!(artifact.verify().is_err());
    assert_eq!(capture_stats()[&path].0, 4);
}

#[test]
fn sealed_scope_checks_its_original_ledger_without_rehashing() {
    let temp = tempfile::tempdir().unwrap();
    fs::write(temp.path().join("recording-run.json"), "{}").unwrap();
    let original = b"{\"number\":1}\n";
    let ledger = temp.path().join("dependencies.jsonl");
    fs::write(&ledger, original).unwrap();
    let path = temp.path().join("dependency-scope.json");
    fs::write(
        &path,
        serde_json::to_vec(&ScopeIndex {
            schema: SCOPE_SCHEMA.into(),
            run_relpath: ".".into(),
            scope: ScopeKind::Case {
                case_id: Uuid::new_v4(),
            },
            locations: vec![ScopeRecordLocation {
                line: 1,
                offset: 0,
                length: original.len() as u64,
                sha256: crate::policy_evidence::digest(original)
                    .trim_start_matches("sha256:")
                    .into(),
                exchange_id: Uuid::new_v4(),
                effect_index: 0,
            }],
        })
        .unwrap(),
    )
    .unwrap();
    std::thread::sleep(std::time::Duration::from_secs(2));
    let artifact = Artifact::capture(&path).unwrap();
    reset_capture_stats();
    artifact.verify().unwrap();
    let modified = fs::metadata(&ledger).unwrap().modified().unwrap();
    fs::write(&ledger, b"{\"number\":9}\n").unwrap();
    fs::File::options()
        .write(true)
        .open(&ledger)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(modified))
        .unwrap();
    assert!(artifact.verify().is_err());
    assert!(capture_stats().is_empty());
}

#[test]
fn rule_plan_carries_the_verified_payload_and_directory_without_a_second_capture()
-> anyhow::Result<()> {
    use crate::policy_evidence::{WitnessManifest, WitnessStore};
    use crate::rewrite::unified_rule::manifest::Bundle;
    let temp = tempfile::tempdir()?;
    let report = temp.path().join("replay.json");
    fs::write(
        &report,
        r#"{"session_id":"test","replay_policy":{"fingerprint":"policy"}}"#,
    )?;
    let store = WitnessStore::new_bound(temp.path(), "test", "policy")?;
    let manifest: WitnessManifest =
        serde_json::from_slice(&serde_json::to_vec(&store.sealed_manifest()?)?)?;
    let mut bundle = Bundle {
        inventory_path: None,
        replay_path: report.clone(),
        replay: serde_json::Value::Null,
        assertions: serde_json::Value::Null,
        cases: BTreeMap::new(),
        artifacts: BTreeMap::new(),
    };
    reset_capture_stats();
    let private = bundle.verify_witnesses(&manifest)?;
    assert!(bundle.artifacts.contains_key(&private));
    assert_eq!(bundle.artifacts.len(), 2);
    assert!(capture_stats().is_empty());
    let directory = temp
        .path()
        .join(&manifest.graph_artifact.as_ref().unwrap().artifact);
    let catalog = &bundle.artifacts[&directory];
    assert_eq!(
        catalog.sha256,
        manifest.graph_artifact.as_ref().unwrap().sha256
    );
    catalog.verify()?;
    let mut bytes = fs::read(&directory)?;
    bytes[0] ^= 1;
    fs::write(&directory, bytes)?;
    assert!(catalog.verify().is_err());
    assert!(bundle.verify_witnesses(&manifest).is_err());
    Ok(())
}
