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

fn selector(value: &str) -> HttpReference {
    HttpReference {
        sha256: digest(value.as_bytes()),
        pointer: "/nested/data".into(),
        encoding: FieldEncoding::Base64,
        extract: "id=([a-z-]+)".into(),
        pattern: "^generated-[a-z-]+$".into(),
    }
}

#[test]
fn only_a_matching_digest_and_complete_payload_can_supply_a_value() -> Result<()> {
    let mut reference = selector("generated-example");
    reference.extract = "(x)(y)".into();
    assert!(Selector::new(reference).is_err());
    let mut sel = Selector::new(selector("generated-example"))?;
    for body in [
        json!({}),
        json!({"nested":{"data":"!"}}),
        json!({"nested":{"data":STANDARD.encode("id=generated-other")}}),
    ] {
        sel.observe(&body);
        assert!(sel.sample("test.site".into()).is_err());
    }
    let body = json!({"nested":{"data":STANDARD.encode("id=generated-example")}});
    let exchange = HttpExchange {
        event_type: "http_exchange".into(),
        capture_complete: true,
        request_body: Some(Body {
            data: STANDARD.encode(body.to_string()),
            encoding: "base64".into(),
            truncated: true,
        }),
    };
    assert!(exchange.json().is_none());
    Ok(())
}

#[tokio::test]
async fn http_reference_loads_only_admitted_http_request_and_validates_candidate() -> Result<()> {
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
        (3, other, "http", "other-case"),
        (5, case, "redis", "other-provider"),
        (7, case, "http", text),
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
            "args":[traffic_model::capture::capture_body(json!({"id":value}).to_string().as_bytes(),4096)],
            "request_body":traffic_model::capture::capture_body(json!({"nested":{"data":STANDARD.encode(format!("id=ignored id={value}"))}}).to_string().as_bytes(),4096)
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
        site: "http_ref/test.site".into(),
        input: Input::Text(serde_json::to_string(&selector(text))?),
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
        source: EvidenceSource::HttpRequest(selector(text)),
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
    let mut literals = Requests::default();
    for (index, expected) in [(0, true), (1, false)] {
        let redis=Input::Text(json!({"index":index,"pointer":"/id","pattern":"other-provider","sha256":digest(b"other-provider")}).to_string());
        let id = literals.register(case, redis, true)?;
        literals.load(root)?;
        assert_eq!(literals.resolve(id, "redis.site".into()).is_ok(), expected);
    }
    for absent in ["other-case", "other-provider"] {
        let reference = literals.register(
            case,
            Input::Text(serde_json::to_string(&selector(absent))?),
            false,
        )?;
        literals.load(root)?;
        assert!(literals.resolve(reference, "test.site".into()).is_err());
    }
    Ok(())
}
