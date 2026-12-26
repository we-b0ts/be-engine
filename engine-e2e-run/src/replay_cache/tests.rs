use super::*;
use plan::ExpectedOperation;
use serde_json::json;
use sha2::{Digest, Sha256};
use traffic_model::observation::local_cache::{CacheOperation, CacheRequestOperation};
use traffic_model::recording::{
    LedgerFileIdentity, MANIFEST_FILE, RecordingManifest, SESSION_RECORDING_SCHEMA,
    SourceArtifactIdentity,
};

fn key() -> CacheKey {
    CacheKey {
        name: "test.pages".into(),
        digest: "a".repeat(64),
    }
}

fn request(case: Uuid, operation: CacheRequestOperation) -> CacheRequest {
    let key = key();
    CacheRequest {
        case_id: Some(case),
        name: key.name,
        key_sha256: key.digest,
        operation,
    }
}

async fn connect(cache: &ManagedCache, request: &CacheRequest) -> Result<BufReader<UnixStream>> {
    let mut stream = UnixStream::connect(cache.socket()).await?;
    write_frame(&mut stream, request).await?;
    Ok(BufReader::new(stream))
}

async fn grant(stream: &mut BufReader<UnixStream>) -> Result<CacheOperation> {
    match read_frame(stream).await? {
        CacheReply::Granted { operation } => Ok(operation),
        CacheReply::Rejected { reason } => anyhow::bail!(reason),
    }
}

#[tokio::test]
async fn hit_waits_for_the_prior_cases_acknowledged_write() -> Result<()> {
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    let miss = CacheOperation::Miss {
        joined_inflight: false,
    };
    let write = CacheOperation::Write { ttl_ms: 30_000 };
    let hit = CacheOperation::Hit {};
    let plan = Plan::from([(
        key(),
        VecDeque::from([
            ExpectedOperation {
                sequence: 1,
                case_id: Some(first),
                operation: miss,
            },
            ExpectedOperation {
                sequence: 2,
                case_id: Some(first),
                operation: write,
            },
            ExpectedOperation {
                sequence: 3,
                case_id: Some(second),
                operation: hit,
            },
        ]),
    )]);
    let cache = ManagedCache::bind(plan, Duration::from_secs(2))?;

    let mut later = connect(&cache, &request(second, hit.request())).await?;
    let mut first_lookup = connect(&cache, &request(first, miss.request())).await?;
    assert_eq!(grant(&mut first_lookup).await?, miss);
    write_frame(first_lookup.get_mut(), &CacheReceipt { applied: true }).await?;

    let mut first_write = connect(&cache, &request(first, write.request())).await?;
    assert_eq!(grant(&mut first_write).await?, write);
    assert!(
        tokio::time::timeout(Duration::from_millis(25), grant(&mut later))
            .await
            .is_err()
    );
    write_frame(first_write.get_mut(), &CacheReceipt { applied: true }).await?;
    assert_eq!(grant(&mut later).await?, hit);
    write_frame(later.get_mut(), &CacheReceipt { applied: true }).await?;
    cache.verify().await
}

#[tokio::test]
async fn write_with_different_ttl_fails_the_resource() -> Result<()> {
    let case = Uuid::new_v4();
    let plan = Plan::from([(
        key(),
        VecDeque::from([ExpectedOperation {
            sequence: 1,
            case_id: Some(case),
            operation: CacheOperation::Write { ttl_ms: 30_000 },
        }]),
    )]);
    let cache = ManagedCache::bind(plan, Duration::from_secs(2))?;
    let mut connection = connect(
        &cache,
        &request(case, CacheRequestOperation::Write { ttl_ms: 60_000 }),
    )
    .await?;
    assert!(matches!(
        read_frame(&mut connection).await?,
        CacheReply::Rejected { .. }
    ));
    assert!(cache.verify().await.is_err());
    Ok(())
}

#[test]
fn replay_reads_only_sealed_local_cache_observations() -> Result<()> {
    use traffic_model::observation::source::{SOURCE_GENERATED_INPUTS, SOURCE_OBSERVATIONS};

    let root = tempfile::tempdir()?;
    let case = Uuid::new_v4();
    let row = json!({
        "sequence": 5,
        "event": {
            "kind":"local_cache","phase":"complete","monotonic_ns":17,
            "context": {
                "scope": {"kind": "case", "case_id": case},
                "task_id": Uuid::new_v4(),
                "operation_id": Uuid::new_v4(),
            },
            "local_cache": {
                "name": key().name,
                "instance_id": Uuid::new_v4(),
                "key_sha256": key().digest,
                "operation": {"kind": "miss", "joined_inflight": false},
            },
        }
    });
    let bytes = format!("{row}\n");
    let observations = root.path().join(SOURCE_OBSERVATIONS);
    fs::write(&observations, &bytes)?;
    let manifest_path = root.path().join(MANIFEST_FILE);
    let mut manifest = RecordingManifest {
        schema: SESSION_RECORDING_SCHEMA.into(),
        run_id: "fixture".into(),
        run_epoch: Uuid::new_v4(),
        process_epochs: Vec::new(),
        capture_policy_identity: String::new(),
        source_artifact: SourceArtifactIdentity::Unavailable {
            reason: "fixture".into(),
        },
        source_python_hash_seed: None,
        sealed: true,
        capture_complete: true,
        coverage: Default::default(),
        records: 0,
        unattributed_records: 0,
        semantic_inventory: Default::default(),
        inputs: Vec::new(),
        files: Vec::new(),
    };
    fs::write(root.path().join(traffic_recording_store::session::FILE), [])?;
    fs::write(&manifest_path, serde_json::to_vec(&manifest)?)?;
    assert!(
        crate::source_observations::load(root.path(), &Default::default())
            .unwrap_err()
            .to_string()
            .contains("not sealed")
    );

    manifest.files.push(LedgerFileIdentity {
        path: SOURCE_OBSERVATIONS.into(),
        length: bytes.len() as u64,
        sha256: format!("{:x}", Sha256::digest(bytes.as_bytes())),
        chunk_root: None,
    });
    fs::write(&manifest_path, serde_json::to_vec(&manifest)?)?;
    // A lone old mixed log cannot be interpreted as an empty set of draws.
    assert!(crate::source_observations::load(root.path(), &Default::default()).is_err());
    let task = Uuid::new_v4();
    let value = format!(
        "{}\n",
        json!({"sequence":6,"event":{"kind":"generated_value","phase":"complete","monotonic_ns":42,
            "context":{"scope":{"kind":"case","case_id":case},"task_id":task,"operation_id":Uuid::new_v4()},
            "generated_value":{"site":"events.tick","input":{"format":"integer","value":10}}
        }})
    );
    let generated = root.path().join(SOURCE_GENERATED_INPUTS);
    fs::write(&generated, &value)?;
    manifest.files.push(LedgerFileIdentity {
        path: SOURCE_GENERATED_INPUTS.into(),
        length: value.len() as u64,
        sha256: traffic_recording_store::source::digest(value.as_bytes()),
        chunk_root: None,
    });
    fs::write(&manifest_path, serde_json::to_vec(&manifest)?)?;
    let corrected = crate::source_observations::load(root.path(), &[task].into())?;
    assert_eq!(corrected.cases_by_task[&task], [case].into());
    fs::write(&generated, b"malformed")?;
    assert!(crate::source_observations::load(root.path(), &[task].into()).is_err());
    // Ordinary planning does not touch the generated stream. The Replay
    // process independently checks that log before consuming any sample.
    let plan = crate::source_observations::load(root.path(), &Default::default())?;
    assert_eq!(plan.cache.get(&key()).unwrap()[0].case_id, Some(case));
    fs::write(
        &observations,
        bytes.replace("\"sequence\":5", "\"sequence\":6"),
    )?;
    assert!(
        crate::source_observations::load(root.path(), &Default::default())
            .unwrap_err()
            .to_string()
            .contains("sealed recording")
    );
    Ok(())
}
