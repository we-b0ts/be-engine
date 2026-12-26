use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result};
use serde_json::json;
use traffic_model::{
    attribution::DependencyOwner,
    capture::capture_body,
    recording::{
        CaptureCoverage, CapturePhase, MANIFEST_FILE, RecordingManifest, SESSION_RECORDING_SCHEMA,
        SemanticInventory, SourceArtifactIdentity,
    },
    session::SessionEvent,
    trace::{CaptureEvent, OutputKind, RecordedEvent},
};
use traffic_protocol::connection::NativeProtocol;
use traffic_recording_store::{
    source::{FileStamp, RecordReader, RecordSource, recording},
    writer::{JsonlBufferSettings, JsonlWriterPool, LedgerFiles, RecordKind, RowLayout, RowStamp},
};

use super::{EventKind, Instant, SequenceRuntime, plan};

mod generated;
mod http_headers;

#[test]
fn engine_failure_preserves_the_first_expected_event() -> Result<()> {
    use super::{SequencePlan, Session, SourceEvent};

    let runtime = SequenceRuntime::new(SequencePlan::compile([SourceEvent {
        sequence: 9,
        dependency_sequence: 0,
        offset_micros: 1,
        kind: EventKind::PrimaryResponseHeaders,
    }])?);
    let mut session = Session::new(runtime, Duration::from_secs(1));
    session.fail_engine(Some(8), "cannot prepare response");
    session.fail(None, None, "later transport error");
    let report = serde_json::to_value(session.report())?;
    assert_eq!(report["failure"]["expected"]["sequence"], 9);
    assert_eq!(report["failure"]["origin"], "engine");
    assert_eq!(report["failure"]["reason"], "cannot prepare response");
    Ok(())
}

async fn empty_runtime(root: &std::path::Path) -> Result<super::ReplayRuntime> {
    use super::{MysqlReplayConfig, ReplayRuntime, write_test_recording_network_manifest};
    let case = root.join("case");
    std::fs::create_dir(&case)?;
    std::fs::write(case.join("dependencies.jsonl"), "")?;
    write_test_recording_network_manifest(root);
    let address = "127.0.0.1:0".parse()?;
    ReplayRuntime::load(
        MysqlReplayConfig {
            case_dir: root.to_owned(),
            selected_case_ids: Vec::new(),
            dns_listen: address,
            tcp_listen: address,
            fake_cidr: "198.18.0.0/15".into(),
            report_path: None,
            session_path: None,
            control_socket_path: None,
            ca_cert_path: Some(root.join("ca.pem")),
            ca_key_path: Some(root.join("ca-key.pem")),
            policy_path: None,
            http_ignore_query_params: Vec::new(),
            process_owned_dependencies: Vec::new(),
            allowed_unused_http: None,
        },
        address,
        address,
    )
    .await
}

#[tokio::test]
async fn a_primary_blocker_matches_only_its_own_event_and_survives_later_reports() -> Result<()> {
    use super::{ReplayControlRequest, SequencePlan, Session, SourceEvent, control};

    let directory = tempfile::tempdir()?;
    let runtime = empty_runtime(directory.path()).await?;
    let timeline = SequenceRuntime::new(SequencePlan::compile([SourceEvent {
        sequence: 42,
        dependency_sequence: 0,
        offset_micros: 0,
        kind: EventKind::PrimaryResponseEnd,
    }])?);
    runtime.state.lock().await.session_events =
        Some(Session::new(timeline, Duration::from_secs(1)));
    let locations = json!({"count":2,"body_codec":"test.pair","differences":[
        {"pointer":"/a", "kind":"value_mismatch"},
        {"pointer":"/other", "kind":"array_length_mismatch"}
    ]});
    let fail = |seq, context: serde_json::Value| {
        let state = runtime.state.clone();
        async move {
            let request: ReplayControlRequest = serde_json::from_value(json!({
                "command":"session_fail", "sequence":seq,"reason":"mismatch", "response_context":context
            }))?;
            Ok::<_, anyhow::Error>(control(&request, state).await)
        }
    };
    for (seq, bad) in [
        (41, locations.clone()),
        (42, json!({"count":1,"differences":[]})),
        (
            42,
            json!({"count":1,"body_codec":"x".repeat(129),"differences":[{"kind":"value_mismatch"}]}),
        ),
        (
            42,
            json!({"count":1,"body_codec":"invalid\nlabel","differences":[{"kind":"value_mismatch"}]}),
        ),
        (
            42,
            json!({"count":1,"differences":[{"kind":"value_mismatch","pointer":"x".repeat(300)}]}),
        ),
        (
            42,
            json!({"count":1,"differences":[{"kind":"value_mismatch","value":"secret"}]}),
        ),
    ] {
        let rejected = fail(seq, bad).await?;
        assert_eq!(rejected["ok"], false);
        assert!(rejected["session_events"]["failure"].is_null());
        assert_eq!(rejected["session_events"]["matched"], 0);
    }
    let blocked = fail(42, locations.clone()).await?;
    let failure = &blocked["session_events"]["failure"];
    assert_eq!(failure["expected"]["sequence"], 42);
    assert!(failure.get("request_context").is_none());
    assert_eq!(failure["response_context"], locations);
    let another = fail(
        42,
        json!({"count":1,"differences":[{"pointer":"/second","kind":"type_mismatch"}]}),
    )
    .await?;
    assert_eq!(another["session_events"]["failure"], *failure);
    Ok(())
}

#[tokio::test]
async fn primary_response_commit_shares_identity_state_with_dependencies() -> Result<()> {
    use super::{ReplayControlRequest, SequencePlan, Session, SourceEvent, control};
    use traffic_contract::identity::IdentityPair;

    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let runtime = empty_runtime(root).await?;
    let timeline = SequenceRuntime::new(SequencePlan::compile(
        [
            EventKind::PrimaryResponseHeaders,
            EventKind::PrimaryResponseEnd,
            EventKind::PrimaryResponseEnd,
        ]
        .into_iter()
        .enumerate()
        .map(|(index, kind)| SourceEvent {
            sequence: index as u64 + 1,
            dependency_sequence: 0,
            offset_micros: index as u64,
            kind,
        }),
    )?);
    let contracts = {
        let mut state = runtime.state.lock().await;
        state.native.prepare_event_session();
        state.native.configure_session_identities(1)?;
        state.session_events = Some(Session::new(timeline, Duration::from_secs(5)));
        state.native.contracts.clone()
    };
    let pair = |source: char, target: char| IdentityPair {
        position: None,
        source: json!(format!("vnc-{}", source.to_string().repeat(24))).to_string(),
        target: json!(format!("vnc-{}", target.to_string().repeat(24))).to_string(),
    };
    let initial = contracts.preview_identity_pairs("session", &[pair('A', 'B')], false)?;
    contracts.commit_comparison(Default::default(), initial)?;

    let commit = |sequence, pairs: Vec<IdentityPair>| {
        let state = runtime.state.clone();
        async move {
            let request: ReplayControlRequest = serde_json::from_value(json!({
                "command": "session_commit",
                "sequence": sequence,
                "identity_pairs": pairs,
                "deferred_response": sequence == 1,
            }))?;
            Ok::<_, anyhow::Error>(control(&request, state).await)
        }
    };
    let preview = || {
        let state = runtime.state.clone();
        let report = root.join("replay.json");
        async move {
            let request = serde_json::from_value(json!({
                "command": "session_policy_inference_preview",
            }))?;
            let (reply, stopping) =
                crate::replay::control::handle_control_request(request, state, Some(report), None)
                    .await;
            assert!(!stopping);
            Ok::<_, anyhow::Error>(reply)
        }
    };
    assert_eq!(preview().await?["ok"], false);
    let headers = commit(1, vec![]).await?;
    assert_eq!(headers["ok"], true);
    assert_eq!(headers["session_events"]["first_deferred_response"], 1);
    assert_eq!(preview().await?["ok"], true);
    let accepted = commit(2, vec![pair('A', 'B'), pair('D', 'E')]).await?;
    assert_eq!(accepted["ok"], true);
    assert_eq!(accepted["session_events"]["first_deferred_response"], 1);
    assert!(accepted["session_events"]["failure"].is_null());
    assert_eq!(preview().await?["ok"], true);
    assert!(!accepted.to_string().contains("vnc-"));
    assert!(
        contracts
            .preview_identity_pairs("session", &[pair('D', 'F')], false)
            .is_err()
    );

    let rejected = commit(3, vec![pair('G', 'H'), pair('A', 'C')]).await?;
    assert_eq!(rejected["ok"], false);
    assert_eq!(rejected["error"], "identity equality relationship changed");
    assert!(!rejected.to_string().contains("vnc-"));
    assert_eq!(rejected["session_events"]["last_sequence"], 2);
    assert_eq!(rejected["session_events"]["first_deferred_response"], 1);
    assert!(
        contracts
            .preview_identity_pairs("session", &[pair('G', 'I')], false)
            .is_ok()
    );
    Ok(())
}

fn recorded<T>(sequence: u64, event: T) -> RecordedEvent<T> {
    RecordedEvent {
        sequence,
        offset_micros: sequence,
        event,
    }
}

#[tokio::test]
async fn unified_session_plans_and_delivers_redis_push_from_recorded_bytes() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let epoch = uuid::Uuid::new_v4();
    let exchange = uuid::Uuid::new_v4();
    let owner = DependencyOwner::Startup {
        process_epoch: epoch,
        initialization_unit: "session".into(),
    };
    let mut ledger = LedgerFiles::initialize_for_mode(root, epoch, epoch, true).await?;
    let mut files = JsonlWriterPool::new(JsonlBufferSettings {
        capacity: 4096,
        flush_interval: Duration::from_secs(30),
    });
    let wire = traffic_protocol_redis::encode_array(&[b"message", b"events", b"a\0b"]);
    let dependency = |sequence, kind, response: &[u8]| {
        json!({
            "recording_id": epoch,
            "capture": {"sequence": sequence, "process_epoch": epoch, "semantic_required": true},
            "outcome": {"kind": "response"},
            "capture_complete": true,
            "event_type": kind,
            "response": capture_body(response, usize::MAX),
        })
    };
    let stamp = |sequence| RowStamp {
        sequence,
        offset_micros: sequence,
    };
    let start = CaptureEvent::Started {
        dependency_sequence: 2,
        phase: CapturePhase::Runtime,
        observed_case: None,
        admitted_case: None,
    };
    let output_start = |dependency_sequence| CaptureEvent::OutputStarted {
        dependency_sequence,
        output: OutputKind::End,
    };
    let output_end = |dependency_sequence| CaptureEvent::Output {
        dependency_sequence,
        output: OutputKind::End,
    };
    ledger
        .append_session_event(&mut files, &recorded(1, SessionEvent::SourceStart))
        .await?;
    ledger.append_event(&mut files, &recorded(2, start)).await?;
    ledger
        .append_session_event(&mut files, &recorded(3, SessionEvent::Ready))
        .await?;
    for (sequence, event) in [
        (4, output_start(2)),
        (
            5,
            CaptureEvent::OutputCancelled {
                dependency_sequence: 2,
                started_sequence: 4,
            },
        ),
        (6, output_end(2)),
    ] {
        ledger
            .append_event(&mut files, &recorded(sequence, event))
            .await?;
    }
    ledger
        .append_event(
            &mut files,
            &recorded(
                7,
                CaptureEvent::MessageStarted {
                    dependency_sequence: 7,
                },
            ),
        )
        .await?;
    ledger
        .append_session_event(
            &mut files,
            &recorded(
                8,
                SessionEvent::PrimaryRequest {
                    exchange,
                    request: json!({"method":"GET", "uri":"/events"}),
                },
            ),
        )
        .await?;
    let push = ledger
        .append_dependency(
            &mut files,
            dependency(7, "redis_pub_sub_push", &wire),
            &owner,
            RecordKind::Message,
            &RowLayout::default(),
            None,
            stamp(9),
        )
        .await?;
    ledger
        .append_event(&mut files, &recorded(10, output_start(7)))
        .await?;
    ledger
        .append_session_event(
            &mut files,
            &recorded(
                11,
                SessionEvent::PrimaryCancel {
                    exchange,
                    reason: "fixture".into(),
                },
            ),
        )
        .await?;
    ledger
        .append_event(&mut files, &recorded(12, output_end(7)))
        .await?;
    ledger
        .append_session_event(&mut files, &recorded(13, SessionEvent::Stop))
        .await?;
    ledger
        .append_event(
            &mut files,
            &recorded(
                14,
                CaptureEvent::MessageStarted {
                    dependency_sequence: 14,
                },
            ),
        )
        .await?;
    ledger
        .append_event(&mut files, &recorded(15, output_end(14)))
        .await?;
    ledger
        .append_dependency(
            &mut files,
            dependency(14, "redis_pub_sub_push", &wire),
            &owner,
            RecordKind::Message,
            &RowLayout::default(),
            None,
            stamp(16),
        )
        .await?;
    ledger
        .append_session_event(
            &mut files,
            &recorded(
                17,
                SessionEvent::SourceExit {
                    status: Some(0),
                    forced_by_recorder: false,
                },
            ),
        )
        .await?;
    // Dependency records can be enqueued in completion order across
    // connections. The earlier admission must still win over the push.
    ledger
        .append_dependency(
            &mut files,
            dependency(2, "redis_exchange", b"+OK\r\n"),
            &owner,
            RecordKind::Exchange,
            &RowLayout::default(),
            None,
            stamp(18),
        )
        .await?;
    ledger
        .append_event(&mut files, &recorded(19, CaptureEvent::Sealed))
        .await?;
    let mut identities = ledger.seal(&mut files).await?;
    identities.extend(traffic_recording_store::session_schedule::seal(root, Vec::new()).await?);
    let manifest = RecordingManifest {
        schema: SESSION_RECORDING_SCHEMA.into(),
        run_id: "unified-session".into(),
        run_epoch: epoch,
        process_epochs: vec![epoch],
        capture_policy_identity: String::new(),
        source_python_hash_seed: None,
        source_artifact: SourceArtifactIdentity::Unavailable {
            reason: "fixture".into(),
        },
        sealed: true,
        capture_complete: true,
        coverage: CaptureCoverage {
            admitted: 3,
            terminal: 3,
            ..Default::default()
        },
        records: 3,
        unattributed_records: 0,
        semantic_inventory: SemanticInventory {
            total_mandatory: 3,
            by_owner_kind: [("startup".into(), 3)].into(),
            ..Default::default()
        },
        inputs: Vec::new(),
        files: identities,
    };
    std::fs::write(
        root.join(MANIFEST_FILE),
        serde_json::to_vec(&manifest.archive())?,
    )?;
    assert!(!root.join("event-locations.bin").exists());
    assert!(!root.join("event-spans.bin").exists());
    assert!(!root.join("dependency-locations.bin").exists());
    assert!(recording::event_index_for_replay(root)?.is_none());

    let plan = plan(root, [2, 7, 14].into(), Default::default())?;
    assert_eq!(
        plan.events()
            .map(|row| (row.sequence, row.kind))
            .collect::<Vec<_>>(),
        [
            (1, EventKind::SessionSourceStart),
            (2, EventKind::Request),
            (3, EventKind::SessionReady),
            (6, EventKind::ResponseEnd),
            (7, EventKind::Message),
            (8, EventKind::PrimaryRequest),
            (10, EventKind::ResponseEndStarted),
            (11, EventKind::PrimaryCancel),
            (12, EventKind::ResponseEnd),
            (13, EventKind::SessionStop),
            (17, EventKind::SessionSourceExit),
        ]
    );
    let path = recording::dependency_path(root);
    // SAFETY: This private temp fixture remains sealed and immutable until the reader drops.
    let reader = Arc::new(Mutex::new(unsafe { RecordReader::for_session_replay(0) }));
    let source = RecordSource::new(&path, FileStamp::read_native(&path)?, reader.clone());
    let body = source
        .reference(push)
        .load_response_bytes()?
        .context("missing raw Redis push")?;
    assert_eq!(body.as_ref(), wire.as_slice());
    let decoder = traffic_protocol_redis::native::Native
        .emission_body_decoder()
        .context("missing Redis push decoder")?;
    let response = decoder(body)?;
    let values = response
        .project()?
        .values
        .into_iter()
        .map(|(path, value)| (path, value.bytes))
        .collect();

    let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
    let summary = traffic_recording_store::session_summary::read(root)?;
    let (mut rolling, first) =
        super::streaming::Source::open(root, summary, 3, Default::default(), reader)?;
    runtime.push_stream(vec![first], false)?;
    assert_eq!(runtime.buffered(), 1);
    assert_eq!(runtime.progress().total, None);
    let deadline = Instant::now() + Duration::from_secs(1);
    runtime.commit_driver(1)?;
    rolling.append_test_window(&runtime)?;
    assert_eq!(runtime.progress().total, Some(plan.event_count()));
    let request = runtime.admit(2)?;
    runtime.commit_driver(3)?;
    request.wait_delivery(deadline).await?;
    request.publish()?;
    let push = runtime.admit(7)?;
    runtime.commit_driver(8)?;
    push.wait_delivery(deadline).await?;
    let mut output = response.output(&values)?;
    let mut delivered = Vec::new();
    traffic_replay::output::deliver(&mut delivered, &mut *output, Some(&push)).await?;
    assert_eq!(delivered, wire);
    push.publish()?;
    assert_eq!(runtime.expected().unwrap().sequence, 11);
    runtime.commit_driver(11)?;
    assert_eq!(runtime.progress().last_sequence, Some(12));
    runtime.commit_driver(13)?;
    assert!(runtime.session_stopped());
    assert!(!runtime.contains(14));
    runtime.commit_driver(17)?;
    assert!(runtime.complete());
    Ok(())
}

#[tokio::test]
async fn persistent_driver_gets_small_acknowledgements_until_a_failure() -> Result<()> {
    use super::{ReplayControlRequest, SequencePlan, Session, SourceEvent, control};

    let dir = tempfile::tempdir()?;
    let runtime = empty_runtime(dir.path()).await?;
    let timeline =
        SequenceRuntime::new(SequencePlan::compile([1, 2].map(|sequence| SourceEvent {
            sequence,
            dependency_sequence: 0,
            offset_micros: 0,
            kind: EventKind::PrimaryResponseEnd,
        }))?);
    runtime.state.lock().await.session_events =
        Some(Session::new(timeline, Duration::from_secs(1)));
    let send = |frame| {
        let state = runtime.state.clone();
        async move {
            let command: ReplayControlRequest = serde_json::from_value(frame)?;
            Ok::<_, anyhow::Error>(control(&command, state).await)
        }
    };
    for frame in [
        json!({"command":"session_wait","sequence":1,"keep_alive":true}),
        json!({"command":"session_commit","sequence":1,"keep_alive":true,"deferred_response":true}),
        json!({"command":"session_wait","sequence":2,"keep_alive":true}),
    ] {
        assert_eq!(send(frame).await?, json!({"ok":true}));
    }
    let status = send(json!({"command":"session_status"})).await?;
    assert_eq!(status["session_events"]["first_deferred_response"], 1);
    assert_eq!(status["session_events"]["matched"], 1);
    assert_eq!(status["session_events"]["expected"]["sequence"], 2);
    let rejected = send(json!({"command":"session_commit","sequence":1,"keep_alive":true})).await?;
    assert_eq!(rejected["ok"], false);
    assert_eq!(rejected["session_events"]["matched"], 1);
    assert_eq!(
        rejected["session_events"]["failure"]["expected"]["sequence"],
        2
    );
    let after = send(json!({"command":"session_wait","sequence":2,"keep_alive":true})).await?;
    assert_eq!(after["ok"], false);
    assert_eq!(
        after["session_events"]["failure"],
        rejected["session_events"]["failure"]
    );
    Ok(())
}
