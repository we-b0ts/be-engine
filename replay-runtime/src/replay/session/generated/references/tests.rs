use super::*;
use crate::protocols::default_providers;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::sync::Arc;
use traffic_model::{
    attribution::DependencyOwner,
    observation::{RequestObservation, generated::ResponseReference},
    recording::{
        CapturePhase, MANIFEST_FILE, RecordingManifest, SESSION_RECORDING_SCHEMA,
        SourceArtifactIdentity, identity::IdentityKind,
    },
    session::SessionEvent,
    trace::{CaptureEvent, RecordedEvent},
};
use traffic_protocol_fixture::NAME as FIXTURE;
use traffic_recording_store::{
    session::ownership::OwnershipOverrides,
    writer::{JsonlBufferSettings, JsonlWriterPool, LedgerFiles, RecordKind, RowLayout, RowStamp},
};

fn reference(protocol: &str, text: &str) -> RequestReference {
    let selector = match protocol {
        "http" | "https" => {
            json!({"kind":"body","pointer":"/nested/data","encoding":"base64","extract":"id=([a-z-]+)"})
        }
        "redis" => json!({"kind":"argument","index":0,"pointer":"/id"}),
        "mysql" => json!({"kind":"quoted_literal"}),
        FIXTURE => json!({"kind":"token"}),
        _ => unreachable!(),
    };
    RequestReference {
        protocol: protocol.to_owned(),
        selector,
        sha256: digest(text.as_bytes()),
        pattern: "generated-[a-z-]+".into(),
    }
}

fn providers() -> Result<DependencyProviders> {
    let mut providers = default_providers().as_ref().clone();
    if providers.by_name(FIXTURE).is_none() {
        providers.register(Arc::new(traffic_protocol_fixture::Provider))?;
    }
    Ok(providers)
}

async fn record(root: &Path) -> Result<(Uuid, Uuid, Uuid)> {
    let epoch = Uuid::new_v4();
    let case = IdentityKind::Case.bridge(epoch, 2);
    let other = IdentityKind::Case.bridge(epoch, 3);
    let context = RequestObservation {
        scope: RequestScope::Case { case_id: case },
        task_id: Uuid::new_v4(),
        operation_id: Uuid::new_v4(),
    };
    let mut ledger = LedgerFiles::initialize_for_mode(root, epoch, epoch, true).await?;
    let mut files = JsonlWriterPool::new(JsonlBufferSettings {
        capacity: 4096,
        flush_interval: std::time::Duration::from_secs(30),
    });
    for (sequence, event) in [
        (1, SessionEvent::SourceStart),
        (
            2,
            SessionEvent::PrimaryRequest {
                exchange: case,
                request: json!({"method":"GET","uri":"/test"}),
            },
        ),
        (
            3,
            SessionEvent::PrimaryRequest {
                exchange: other,
                request: json!({"method":"GET","uri":"/other"}),
            },
        ),
    ] {
        ledger
            .append_session_event(
                &mut files,
                &RecordedEvent {
                    sequence,
                    offset_micros: sequence,
                    event,
                },
            )
            .await?;
    }
    let records = [
        (4, other, "http", "generated-other"),
        (6, case, "redis", "generated-redis"),
        (8, case, "http", "generated-http"),
        (10, case, "mysql", "generated-sql"),
        (12, case, FIXTURE, "generated-token"),
    ];
    for (seq, owner, protocol, value) in records {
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
        // All fields are present. Only the declared protocol may inspect one.
        let row = json!({
            "recording_id":epoch,
            "capture":{"sequence":seq,"process_epoch":epoch,"protocol_ref":{"protocol":protocol}},
            "event_type":if protocol == FIXTURE { traffic_protocol_fixture::EVENT.to_owned() } else { format!("{protocol}_exchange") },
            "capture_complete":true,"outcome":{"kind":"response"},
            "args":[traffic_model::capture::capture_body(json!({"id":value}).to_string().as_bytes(),4096)],
            "request_body":traffic_model::capture::capture_body(json!({"nested":{"data":STANDARD.encode(format!("id=ignored id={value}"))}}).to_string().as_bytes(),4096),
            "sql":format!("INSERT INTO t VALUES ('unrelated','{value}','generated-second')"),
            "wire_complete":true,"input":serde_json::to_vec(&json!({"token":value}))?,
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
    for (sequence, event) in [
        (
            14,
            SessionEvent::PrimaryResponsePart {
                exchange: other,
                part: 1,
                data_base64: STANDARD.encode(br#"{"url":"id=generated-cancel"}"#),
            },
        ),
        (
            15,
            SessionEvent::PrimaryCancel {
                exchange: other,
                reason: "client".into(),
            },
        ),
        (
            16,
            SessionEvent::PrimaryResponsePart {
                exchange: case,
                part: 1,
                data_base64: STANDARD.encode(br#"{"url":"id=generated-"#),
            },
        ),
        (
            17,
            SessionEvent::PrimaryResponsePart {
                exchange: case,
                part: 2,
                data_base64: STANDARD.encode(br#"ticket"}"#),
            },
        ),
        (18, SessionEvent::PrimaryResponseEnd { exchange: case }),
        (19, SessionEvent::Stop),
    ] {
        ledger
            .append_session_event(
                &mut files,
                &RecordedEvent {
                    sequence,
                    offset_micros: sequence,
                    event,
                },
            )
            .await?;
    }
    let mut identities = ledger.seal(&mut files).await?;
    let mut observations = traffic_recording_store::observations::ObservationWriter::create(root)?;
    for (index, sample) in [
        json!({"site":"example.out","reference":Reference::Request(reference("https","generated-http"))}),
        json!({"site":"example.in","reference":Reference::Request(reference("redis","generated-redis"))}),
        json!({"site":"example.sql","reference":Reference::Request(reference("mysql","generated-sql"))}),
        json!({"site":"example.sql2","reference":Reference::Request(reference("mysql","generated-second"))}),
        json!({"site":"example.extension","reference":Reference::Request(reference(FIXTURE,"generated-token"))}),
        json!({"site":"example.ticket","reference":{"kind":"response","pointer":"/url","extract":"id=([a-z-]+)","pattern":"generated-[a-z]+"}}),
        json!({"site":"http_ref/plain","input":{"format":"unix_seconds","value":123}}),
    ].iter().enumerate() {
        let event=serde_json::from_value(json!({"kind":"generated_value","phase":"complete","monotonic_ns":1,"context":context,"generated_value":sample}))?;
        observations.append(event,index as u64+2).await?;
    }
    identities.extend(observations.finish().await?.into_identities(root)?);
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
        records: records.len() as u64,
        unattributed_records: 0,
        semantic_inventory: Default::default(),
        inputs: Vec::new(),
        files: identities,
    };
    std::fs::write(root.join(MANIFEST_FILE), serde_json::to_vec(&manifest)?)?;
    Ok((epoch, case, other))
}

#[tokio::test]
async fn mixed_providers_and_frozen_corrections_share_the_same_contract() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let (epoch, case, other) = record(root).await?;
    let providers = providers()?;
    let mut missing = DependencyProviders::default();
    for entry in providers
        .registrations()
        .iter()
        .filter(|e| e.kind.as_str() != FIXTURE)
    {
        missing.register(entry.provider.clone())?;
    }
    let unavailable = Inputs::load(root, None, &missing).unwrap_err();
    assert!(format!("{unavailable:#}").contains("installed provider"));
    let mut plan = json!({"recording_id":"test","recording_epoch":epoch,"dependencies":{},
    "generated_cases":{"2":case},"generated_sites":[{"observation":1,"source_site":"example.out","target_site":"example.http"}],
    "generated_inputs":[
        {"case_request_seq":2,"site":"correction.http","evidence_seq":9,"source":Reference::Request(reference("http","generated-http"))},
        {"case_request_seq":2,"site":"correction.redis","evidence_seq":6,"source":Reference::Request(reference("redis","generated-redis"))},
        {"case_request_seq":2,"site":"correction.sql","evidence_seq":11,"source":Reference::Request(reference("mysql","generated-sql"))},
        {"case_request_seq":2,"site":"correction.extension","evidence_seq":12,"source":Reference::Request(reference(FIXTURE,"generated-token"))},
    ]});
    let load = |doc: Value| {
        Inputs::load(
            root,
            Some(&serde_json::from_value::<OwnershipOverrides>(doc)?),
            &providers,
        )
    };
    let mut inputs = load(plan.clone())?;
    let task_id = Uuid::new_v4();
    let request = |id, name: &str, text: &str| Request {
        version: 1,
        generated_value: name.into(),
        scope: RequestScope::Case { case_id: id },
        task_id,
        format: Format::Text,
        candidate: Some(text.into()),
    };
    for (site, value) in [
        ("example.http", "generated-http"),
        ("example.in", "generated-redis"),
        ("example.sql", "generated-sql"),
        ("example.sql2", "generated-second"),
        ("example.extension", "generated-token"),
        ("example.ticket", "generated-ticket"),
        ("correction.http", "generated-http"),
        ("correction.redis", "generated-redis"),
        ("correction.sql", "generated-sql"),
        ("correction.extension", "generated-token"),
    ] {
        assert!(inputs.take(request(other, site, "generated-new")).is_err());
        let invalid = inputs
            .take(request(case, site, "private-raw-candidate"))
            .err()
            .unwrap();
        let detail = &invalid.downcast_ref::<Rejected>().unwrap().context;
        assert_eq!(detail.kind, Problem::InvalidCandidate);
        assert_eq!(detail.focus.case_request_seq, Some(2));
        assert_eq!(detail.focus.next_format, Some(Format::Text));
        assert_eq!(detail.focus.consumed, 0);
        assert_eq!(detail.focus.remaining, 1);
        assert_eq!(
            detail.focus.next_observation.is_some(),
            site.starts_with("example.")
        );
        assert_eq!(
            detail.focus.next_evidence_seq.is_some(),
            site.starts_with("correction.")
        );
        assert_eq!(detail.other_sites.len(), 4);
        let report = serde_json::to_string(detail)?;
        assert!(
            !report.contains(value)
                && !report.contains("private-raw-candidate")
                && !report.contains("sha256")
        );
        assert!(
            matches!(inputs.take(request(case,site,"generated-new"))?,Input::Text(actual) if actual==value)
        );
        assert!(inputs.take(request(case, site, "generated-new")).is_err());
    }
    assert!(matches!(
        inputs.take(Request {
            format: Format::UnixSeconds,
            candidate: None,
            ..request(case, "http_ref/plain", "")
        })?,
        Input::UnixSeconds(123)
    ));
    inputs.verify()?;
    for (key, value) in [
        ("pattern", json!("impossible")),
        ("sha256", json!(digest(b"generated-other"))),
    ] {
        let mut broken = plan.clone();
        broken["generated_inputs"][0]["source"][key] = value;
        let err = load(broken).unwrap_err();
        assert!(!format!("{err:#}").contains("generated-http"));
    }
    let mut collision = plan.clone();
    collision["generated_sites"][0]["target_site"] = json!("example.in");
    assert!(load(collision).is_err());
    for seq in [6, 7] {
        plan["generated_inputs"][0]["evidence_seq"] = json!(seq);
        let err = load(plan.clone()).unwrap_err();
        assert!(format!("{err:#}").contains("another protocol"), "{err:#}");
    }
    Ok(())
}

#[test]
fn inline_only_never_opens_a_timeline() -> Result<()> {
    let root = tempfile::tempdir()?;
    References::default().load(&root.path().join("absent"), &default_providers())?;
    Ok(())
}

#[tokio::test]
async fn admission_and_digest_cannot_be_inferred_from_any_other_exchange() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let (_, case, _) = record(root).await?;
    let providers = providers()?;
    let mut references = References::default();
    let mut absent = Vec::new();
    // observed_case agrees with 'case', but the admission belongs to 'other'.
    for name in ["generated-other", "generated-redis", "generated-unknown"] {
        absent.push(references.record(
            case,
            Reference::Request(reference("http", name)),
            &providers,
        )?);
    }
    let mut wrong = reference("redis", "generated-redis");
    wrong.selector["index"] = json!(1);
    absent.push(references.record(case, Reference::Request(wrong), &providers)?);
    let mut resolved = references.load(root, &providers)?;
    for draw in absent {
        let err = resolved
            .sample("test.value".into(), draw)
            .err()
            .context("wrong request supplied input")?;
        assert!(!format!("{err:#}").contains("generated-"));
    }
    Ok(())
}

#[tokio::test]
async fn parseable_prefix_before_cancel_is_never_a_complete_response() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let (_, case, other) = record(root).await?;
    let providers = providers()?;
    let mut references = References::default();
    references.record(
        other,
        Reference::Response(ResponseReference {
            pointer: "/url".into(),
            extract: "id=(.+)".into(),
            pattern: "generated-.+".into(),
        }),
        &providers,
    )?;
    let error = references
        .load(root, &providers)
        .err()
        .context("accepted cancelled response")?;
    assert!(format!("{error:#}").contains("cancelled at 15"));
    let correction: GeneratedEvidence = serde_json::from_value(json!({"site":"test.ticket",
        "case_request_seq":3,"evidence_seq":14,"source":{"kind":"response_part","pointer":"/url",
            "extract":"id=([a-z-]+)","pattern":"generated-[a-z]+"}}))?;
    for (id, valid) in [(case, false), (other, true)] {
        let mut selection = References::default();
        let draw =
            selection.correction(&correction, RequestScope::Case { case_id: id }, &providers)?;
        let resolved = selection.load(root, &providers);
        assert_eq!(resolved.is_ok(), valid);
        if valid {
            let sample = resolved?.sample(correction.site.clone(), draw)?;
            sample.validate()?;
            assert!(matches!(sample.input,Input::Text(ref s) if s=="generated-cancel"));
        }
    }
    Ok(())
}

#[test]
fn a_response_selector_needs_one_unique_capture_at_the_declared_path() -> Result<()> {
    let case = Uuid::new_v4();
    let field = ResponseField {
        case,
        pointer: "/url".into(),
        extract: Some(extraction("[?&]key=([a-z]+)")?),
        slot: 0,
    };
    assert_eq!(
        field.read(
            case,
            &serde_json::from_value(json!({"url":"https://example.org/?key=abc"}))?
        )?,
        "abc"
    );
    for doc in [
        json!({"url":"?key=abc&key=def"}),
        json!({"other":"?key=abc"}),
        json!({"url":"no key"}),
    ] {
        assert!(field.read(case, &serde_json::from_value(doc)?).is_err());
    }
    Ok(())
}

#[test]
fn response_references_resolve_only_the_instance_codec_before_reading_data() -> Result<()> {
    let mut empty = DependencyProviders::default();
    *empty.bindings_mut() = Default::default();
    let root = tempfile::tempdir()?;
    let absent = root.path().join("absent");
    References::default().load(&absent, &empty)?;
    let mut references = References::default();
    references.record(
        Uuid::new_v4(),
        Reference::Response(ResponseReference {
            pointer: "/url".into(),
            extract: "id=(.+)".into(),
            pattern: "generated-.+".into(),
        }),
        &empty,
    )?;
    let err = references
        .load(&absent, &empty)
        .err()
        .context("missing JSON codec")?;
    let error = format!("{err:#}");
    assert!(
        error.contains("json") && error.contains("not installed"),
        "{error}"
    );
    Ok(())
}
