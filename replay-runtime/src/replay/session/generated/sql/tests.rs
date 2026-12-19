use super::*;
use serde_json::json;
use traffic_model::{
    attribution::DependencyOwner,
    observation::{RequestObservation, local_cache::SOURCE_OBSERVATIONS},
    recording::{
        CapturePhase, LedgerFileIdentity, MANIFEST_FILE, RecordingManifest,
        SESSION_RECORDING_SCHEMA, SourceArtifactIdentity, identity::IdentityKind,
    },
    trace::{CaptureEvent, RecordedEvent},
};
use traffic_recording_store::writer::{
    JsonlBufferSettings, JsonlWriterPool, LedgerFiles, RecordKind, RowLayout, RowStamp,
};

fn selector(value: &str, pattern: &str) -> Input {
    Input::Text(json!({"sha256":digest(value.as_bytes()),"pattern":pattern}).to_string())
}

#[test]
fn sql_reference_requires_no_recording_without_selectors() -> Result<()> {
    let directory = tempfile::tempdir()?;
    Literals::default().load(&directory.path().join("absent"))
}

#[test]
fn exact_statement_reference_matches_digest_and_checks_the_pattern() -> Result<()> {
    let protected = "synthetic-password-hash";
    let sql = format!("INSERT INTO users VALUES ('unrelated', '{protected}')");
    let sha256 = digest(protected.as_bytes());
    let sample = resolve_literal("test.password".into(), &sql, &sha256, "^synthetic-.+$")?;
    assert!(matches!(sample.input, Input::Text(value) if value == protected));
    let error = resolve_literal("test.password".into(), &sql, &sha256, "^unrelated$")
        .err()
        .context("accepted a sample that disagrees with the reference pattern")?;
    assert!(!format!("{error:#}").contains(protected));
    Ok(())
}

#[test]
fn sql_reference_rejects_invalid_selectors_and_never_reports_protected_values() -> Result<()> {
    let case = Uuid::new_v4();
    let mut literals = Literals::default();
    for invalid in [
        Input::Integer(1),
        Input::Text("not JSON".into()),
        Input::Text(r#"{"sha256":"bad","pattern":".+"}"#.into()),
    ] {
        assert!(literals.register(case, invalid).is_err());
    }
    let text = "example-random-value";
    for pattern in ["random", "["] {
        let reference = literals.register(case, selector(text, pattern))?;
        literals.observe(case, &format!("SELECT '{text}'"));
        let err = literals
            .resolve(case, "sample".into(), reference)
            .err()
            .context("accepted invalid pattern")?;
        assert!(!format!("{err:#}").contains(text));
    }
    Ok(())
}

#[tokio::test]
async fn sql_reference_loads_only_admitted_mysql_request_and_validates_candidate() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let epoch = Uuid::new_v4();
    let case = IdentityKind::Case.bridge(epoch, 1);
    let other = IdentityKind::Case.bridge(epoch, 2);
    let scope = RequestScope::Case { case_id: case };
    let context = RequestObservation {
        scope,
        task_id: Uuid::new_v4(),
        operation_id: Uuid::new_v4(),
    };
    let mut ledger = LedgerFiles::initialize_for_mode(root, epoch, epoch, true).await?;
    let mut files = JsonlWriterPool::new(JsonlBufferSettings {
        capacity: 4096,
        flush_interval: std::time::Duration::from_secs(30),
    });
    let text = "generated-test-literal";
    for (seq, owner, protocol, value) in [
        (3, other, "mysql", "other-case"),
        (5, case, "redis", "other-provider"),
        (7, case, "mysql", text),
    ] {
        ledger
            .append_event(
                &mut files,
                &RecordedEvent {
                    sequence: seq,
                    offset_micros: seq,
                    event: CaptureEvent::Started {
                        dependency_sequence: seq,
                        phase: CapturePhase::Runtime,
                        observed_case: Some(case),
                        admitted_case: Some(owner),
                    },
                },
            )
            .await?;
        let row = json!({
            "recording_id":epoch,
            "capture":{"sequence":seq,"process_epoch":epoch,"protocol_ref":{"protocol":protocol}},
            "event_type": format!("{protocol}_exchange"),
            "capture_complete":true,"outcome":{"kind":"response"},
            "sql":format!("INSERT INTO t VALUES ('unrelated','{value}')")
        });
        ledger
            .append_dependency(
                &mut files,
                row,
                &DependencyOwner::Case {
                    origin_case_id: owner,
                    task_instance: None,
                },
                RecordKind::Exchange,
                &RowLayout::default(),
                None,
                RowStamp {
                    sequence: seq + 1,
                    offset_micros: seq + 1,
                },
            )
            .await?;
    }
    let mut identities = ledger.seal(&mut files).await?;
    let sample = Sample {
        site: "sql_ref/test.site".into(),
        input: selector(text, "generated-[a-z-]+"),
        constraint: Some(Constraint::Regex {
            pattern: ".+".into(),
        }),
    };
    let mut frame = serde_json::to_vec(
        &json!({"sequence":1,"event":{"kind":"generated_value","phase":"complete","context":context,"generated_value":sample}}),
    )?;
    frame.push(b'\n');
    std::fs::write(root.join(SOURCE_OBSERVATIONS), &frame)?;
    identities.push(LedgerFileIdentity {
        path: SOURCE_OBSERVATIONS.into(),
        length: frame.len() as u64,
        sha256: digest(&frame),
        chunk_root: None,
    });
    let manifest = RecordingManifest {
        schema: SESSION_RECORDING_SCHEMA.into(),
        run_id: "test".into(),
        run_epoch: epoch,
        process_epochs: vec![epoch],
        capture_policy_identity: "test".into(),
        source_python_hash_seed: None,
        source_artifact: SourceArtifactIdentity::Unavailable {
            reason: "fixture".into(),
        },
        sealed: true,
        capture_complete: true,
        coverage: Default::default(),
        records: 3,
        unattributed_records: 0,
        semantic_inventory: Default::default(),
        inputs: Vec::new(),
        files: identities,
    };
    std::fs::write(root.join(MANIFEST_FILE), serde_json::to_vec(&manifest)?)?;
    use traffic_recording_store::session::ownership::{EvidenceSource, GeneratedEvidence};
    let mut correction = GeneratedEvidence {
        before_observation: None,
        after_last_observation: None,
        case_request_seq: Some(1),
        source_task_id: None,
        evidence_seq: 7,
        site: "test.recovered".into(),
        repeat: None,
        source: EvidenceSource::MysqlLiteral {
            sha256: digest(text.as_bytes()),
            pattern: "^generated-[a-z-]+$".into(),
        },
    };
    let sample = super::super::evidence::recover(root, &correction, scope)?;
    assert!(matches!(sample.input, Input::Text(value) if value == text));
    correction.evidence_seq = 5;
    assert!(super::super::evidence::recover(root, &correction, scope).is_err());
    let mut inputs = Inputs::load(root, None)?;
    let request = |candidate: &str| Request {
        version: 1,
        generated_value: "test.site".into(),
        scope,
        task_id: context.task_id,
        format: Format::Text,
        candidate: Some(candidate.into()),
    };
    assert!(inputs.take(request("invalid")).is_err());
    assert!(matches!(inputs.take(request("generated-new"))?,Input::Text(value) if value==text));
    assert!(inputs.take(request("generated-new")).is_err());
    let mut literals = Literals::default();
    for absent in ["other-case", "other-provider"] {
        let reference = literals.register(case, selector(absent, ".+"))?;
        literals.load(root)?;
        assert!(
            literals
                .resolve(case, "test.site".into(), reference)
                .is_err()
        );
    }
    Ok(())
}
