use std::borrow::Cow;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use traffic_model::observation::task::{Acknowledgement, NamedTask, Registration};
use traffic_model::recording::{CaptureMetadata, ProtocolRef};
use traffic_protocol::evidence::EvidenceSecrets;
use traffic_protocol::{ProtocolId, connection::Endpoint};
use traffic_replay::{ReplaySource, SequenceBinding, SequencePlan, SourceEvent, StreamEvent};
use uuid::Uuid;

use super::*;
use crate::replay::{
    MysqlReplayConfig, ReplayControlRequest, ReplayProtocol, ReplayRuntime, ReplayTarget,
    session::Session,
    test_support::{http_process_observation, serve_native, with_http_process_metadata},
    write_test_recording_network_manifest,
};

struct PlainHeaders;

impl EvidenceSecrets for PlainHeaders {
    fn unseal_text<'a>(&self, _label: &str, value: &'a str) -> Result<Cow<'a, str>> {
        Ok(Cow::Borrowed(value))
    }
}

struct Fixture {
    _directory: tempfile::TempDir,
    report: std::path::PathBuf,
    runtime: ReplayRuntime,
    sequence: u64,
}

const SEQUENCE: u64 = 7;

impl Fixture {
    async fn new(source_uri: &str, source_body: Option<&str>) -> Result<Self> {
        Self::with_exchange(
            http_exchange(SEQUENCE, source_uri, source_body),
            source_body.is_some(),
        )
        .await
    }

    async fn with_exchange(exchange: Value, use_policy: bool) -> Result<Self> {
        Self::with_exchanges(vec![exchange], use_policy, None, None).await
    }

    async fn with_exchanges(
        exchanges: Vec<Value>,
        use_policy: bool,
        reviewed: Option<&str>,
        stream: Option<Vec<StreamEvent>>,
    ) -> Result<Self> {
        Self::with_task_paths(exchanges, use_policy, reviewed, stream, &[]).await
    }

    async fn with_task_paths(
        exchanges: Vec<Value>,
        use_policy: bool,
        reviewed: Option<&str>,
        stream: Option<Vec<StreamEvent>>,
        task_paths: &[NamedTask],
    ) -> Result<Self> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let case = root.join("case");
        std::fs::create_dir(&case)?;
        std::fs::write(case.join("dependencies.jsonl"), "")?;
        write_test_recording_network_manifest(root);
        let policy_path = if let Some(reviewed) = reviewed {
            let project = root.join(".traffic-e2e");
            std::fs::create_dir(&project)?;
            std::fs::write(
                project.join("project.yaml"),
                "project:\n  policy: .traffic-e2e/policy.yaml\n",
            )?;
            std::fs::write(project.join("policy-reviewed.yaml"), reviewed)?;
            Some(project.join("policy.yaml"))
        } else {
            use_policy.then(|| root.join("policy.yaml"))
        };
        if let Some(path) = &policy_path {
            std::fs::write(path, "format: traffic-policy/v3\n")?;
            std::fs::write(
                case.join("request.json"),
                serde_json::to_vec(&json!({
                    "method": "GET", "uri": "/api", "timestamp": chrono::Utc::now(),
                    "headers": {}, "body": capture_body(b"", usize::MAX)
                }))?,
            )?;
            std::fs::write(
                case.join("expected-response.json"),
                serde_json::to_vec(&json!({
                    "status": 200, "headers": {}, "body": capture_body(b"", usize::MAX)
                }))?,
            )?;
        }
        let address = "127.0.0.1:0".parse()?;
        let report = root.join("reports/replay-report.json");
        let runtime = ReplayRuntime::load(
            MysqlReplayConfig {
                case_dir: root.to_owned(),
                selected_case_ids: Vec::new(),
                dns_listen: address,
                tcp_listen: address,
                fake_cidr: "198.18.0.0/15".into(),
                report_path: Some(report.clone()),
                session_path: None,
                control_socket_path: None,
                ca_cert_path: Some(root.join("ca.pem")),
                ca_key_path: Some(root.join("ca-key.pem")),
                policy_path,
                http_ignore_query_params: Vec::new(),
                process_owned_dependencies: Vec::new(),
                allowed_unused_http: None,
            },
            address,
            address,
        )
        .await?;
        let sequence = SEQUENCE;
        let requests = (0..exchanges.len()).map(|index| sequence + 2 * index as u64);
        let timeline = if let Some(events) = stream {
            let timeline = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
            timeline.push_stream(events, true)?;
            timeline
        } else {
            SequenceRuntime::with_session_timing(
                SequencePlan::compile(requests.clone().flat_map(|sequence| {
                    [EventKind::Request, EventKind::ResponseEnd]
                        .into_iter()
                        .enumerate()
                        .map(move |(index, kind)| SourceEvent {
                            sequence: sequence + index as u64,
                            dependency_sequence: sequence,
                            offset_micros: 0,
                            kind,
                        })
                }))?,
                Some(Duration::ZERO),
                [],
            )
        };
        let mut session = Session::new(timeline.clone(), Duration::from_secs(5));
        session.task_paths = crate::replay::session::task_paths::TaskPaths::new(task_paths);
        session.prepare_evidence(&report).await?;
        {
            let mut state = runtime.state.lock().await;
            state.active_case_id = None;
            state.native.prepare_event_session();
            let projection = state.native.contracts.clone();
            if timeline.is_streaming() {
                state.native.core.enable_streaming()?;
                state
                    .native
                    .configure_streaming_contracts(projection.clone())?;
            }
            state
                .native
                .configure_event_session_request_projection(Some(projection));
            for task in task_paths {
                state.native.core.protect_task(task.scope, task.task_id);
            }
            for exchange in &exchanges {
                state.native.register(
                    exchange,
                    ReplaySource::Startup,
                    None,
                    0,
                    &mut Default::default(),
                    &PlainHeaders,
                )?;
            }
            state.native.configure_session_identities(exchanges.len())?;
            state.native.core.seal();
            let binding = if timeline.is_streaming() {
                SequenceBinding::streaming_session(timeline)
            } else {
                SequenceBinding::new(timeline, requests.enumerate())
            };
            state.native.core.lifecycle.sequence.attach_run(binding);
            state.session_events = Some(session);
        }
        Ok(Self {
            _directory: directory,
            report,
            runtime,
            sequence,
        })
    }

    async fn control(&self, command: &str) -> Result<Value> {
        let request: ReplayControlRequest = serde_json::from_value(json!({"command": command}))?;
        let (response, stopping) = crate::replay::handle_control_request(
            request,
            self.runtime.state.clone(),
            Some(self.report.clone()),
            None,
        )
        .await;
        assert!(!stopping);
        Ok(response)
    }

    async fn request(
        &self,
        endpoint: &str,
        method: &str,
        uri: &str,
        tag: &str,
        body: Option<&str>,
    ) -> Result<(String, Result<()>)> {
        let payload = match body {
            Some(body) => format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
            None => "\r\n".into(),
        };
        self.send(
            endpoint,
            &format!(
                "{method} {uri} HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\nX-Test-Tag: {tag}\r\n{payload}"
            ),
        )
        .await
    }

    async fn send(&self, endpoint: &str, request: &str) -> Result<(String, Result<()>)> {
        let (mut client, task) = self.connect(endpoint).await?;
        client
            .write_all(with_http_process_metadata(request).as_bytes())
            .await?;
        let mut delivered = String::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            client.read_to_string(&mut delivered),
        )
        .await??;
        Ok((delivered, task.await?))
    }

    async fn connect(
        &self,
        endpoint: &str,
    ) -> Result<(tokio::net::TcpStream, tokio::task::JoinHandle<Result<()>>)> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        let (server, _) = listener.accept().await?;
        let target = ReplayTarget {
            host: endpoint.into(),
            port: 80,
            fake_ip: "198.18.0.1".parse()?,
            protocol: ReplayProtocol::new(traffic_protocol::ProtocolId::new("http")),
        };
        let task = tokio::spawn(serve_native(server, target, self.runtime.state.clone()));
        Ok((client, task))
    }
}

#[tokio::test]
async fn ownership_binds_reversed_http_requests_to_their_process_tasks() -> Result<()> {
    let uri = "/dependency";
    let body = r#"{"message":"same"}"#;
    let outputs = ["first response", "second response"];
    let mut exchanges = Vec::new();
    let mut source_tasks = Vec::new();
    for (offset, output) in outputs.iter().enumerate() {
        let observation = http_process_observation();
        let sequence = SEQUENCE + offset as u64;
        let mut exchange = http_exchange(sequence, uri, Some(body));
        exchange["observation"] = json!(observation);
        exchange["response_body"] = json!(capture_body(output.as_bytes(), usize::MAX));
        exchanges.push(exchange);
        source_tasks.push(NamedTask {
            scope: observation.scope,
            task_id: observation.task_id,
            path: format!("workers/worker-{offset}"),
        });
    }
    let stream = [
        (7, 7, EventKind::Request),
        (8, 8, EventKind::Request),
        (9, 8, EventKind::ResponseEnd),
        (10, 7, EventKind::ResponseEnd),
    ]
    .into_iter()
    .map(|(sequence, dependency_sequence, kind)| StreamEvent {
        source: SourceEvent {
            sequence,
            dependency_sequence,
            kind,
            offset_micros: 0,
        },
        receipt_start: None,
    })
    .collect();
    let fixture =
        Fixture::with_task_paths(exchanges, true, None, Some(stream), &source_tasks).await?;
    let socket = fixture._directory.path().join("tasks.sock");
    let listener = crate::replay::timers::transport::Listener::bind(&socket)?;
    let server = tokio::spawn(listener.run(fixture.runtime.state.clone()));
    let targets = [http_process_observation(), http_process_observation()];
    for index in [1, 0] {
        let mut stream = tokio::net::UnixStream::connect(&socket).await?;
        let request = Registration {
            version: 1,
            task: NamedTask {
                task_id: targets[index].task_id,
                ..source_tasks[index].clone()
            },
        };
        let mut frame = serde_json::to_vec(&request)?;
        frame.push(b'\n');
        stream.write_all(&frame).await?;
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut reply)).await??;
        assert_eq!(
            serde_json::from_slice::<Acknowledgement>(&reply)?,
            Acknowledgement::Registered
        );
    }

    let send = |target: traffic_model::observation::RequestObservation| {
        format!(
            "POST {uri} HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\nX-Test-Tag: private-source\r\nx-traffic-e2e-request-meta: - {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            target.task_id,
            target.operation_id,
            body.len()
        )
    };
    let (mut second, second_task) = fixture.connect("api.test").await?;
    second.write_all(send(targets[1]).as_bytes()).await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(120), second.read_u8())
            .await
            .is_err()
    );

    let (mut first, first_task) = fixture.connect("api.test").await?;
    first.write_all(send(targets[0]).as_bytes()).await?;
    for (mut socket, task, expected) in [
        (first, first_task, outputs[0]),
        (second, second_task, outputs[1]),
    ] {
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(3), socket.read_to_string(&mut response))
            .await??;
        task.await??;
        assert!(response.ends_with(expected));
    }
    server.abort();
    assert_eq!(
        fixture.control("session_status").await?["session_events"]["complete"],
        true
    );
    Ok(())
}

#[tokio::test]
async fn missing_target_http_case_id_reports_the_current_source_seq() -> Result<()> {
    let fixture = Fixture::new("/dependency", None).await?;
    let (mut client, task) = fixture.connect("api.test").await?;
    client
        .write_all(b"GET /dependency?secret=hidden HTTP/1.1\r\nHost: api.test\r\n\r\n")
        .await?;
    assert!(task.await?.is_err());

    let status = fixture.control("session_status").await?;
    let failure = &status["session_events"]["failure"];
    assert_eq!(failure["expected"]["sequence"], SEQUENCE);
    assert_eq!(
        failure["reason"],
        "Replay waiting at Source seq 7: Target HTTP dependency GET /dependency is missing Case ID metadata"
    );
    Ok(())
}

#[tokio::test]
async fn signing_date_is_compared_at_request_head_before_body_arrives() -> Result<()> {
    let authorization = |date: &str| {
        format!(
            "AWS4-HMAC-SHA256 Credential=test-key/{date}/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature={}",
            "a".repeat(64)
        )
    };
    let mut source = http_exchange(SEQUENCE, "/signed", Some("{}"));
    source["capture"]["started_at"] = json!("2026-11-29T15:18:33Z");
    source["request_headers"]["x-amz-date"] = json!(["20261129T151833Z"]);
    source["request_headers"]["authorization"] = json!([authorization("20261129")]);
    let fixture = Fixture::with_exchange(source, false).await?;
    let (mut client, task) = fixture.connect("api.test").await?;
    let signing_time = chrono::Utc::now();
    let signing_date = signing_time.format("%Y%m%dT%H%M%SZ");
    let authorization = authorization(&signing_time.format("%Y%m%d").to_string());
    client
        .write_all(
            with_http_process_metadata(&format!(
                "POST /signed HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 2\r\nX-Test-Tag: private-source\r\nX-Amz-Date: {signing_date}\r\nAuthorization: {authorization}\r\n\r\n"
            ))
            .as_bytes(),
        )
        .await?;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !fixture
            .runtime
            .state
            .lock()
            .await
            .native
            .inputs
            .has_in_flight()
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    tokio::time::sleep(Duration::from_secs(3)).await;
    client.write_all(b"{}").await?;
    let mut response = String::new();
    tokio::time::timeout(Duration::from_secs(7), client.read_to_string(&mut response)).await??;
    task.await??;
    assert!(response.starts_with("HTTP/1.1 200 OK"));
    Ok(())
}

#[tokio::test]
async fn managed_websocket_refusal_merges_alternate_and_relaxed_request_candidates() -> Result<()> {
    let mut source = http_exchange(SEQUENCE, "/connect?room=one", None);
    source["response_status"] = json!(400);
    source["request_headers"] = json!({
        "host":["api.test"], "connection":["Upgrade"], "upgrade":["websocket"],
        "sec-websocket-version":["13"], "sec-websocket-key":["dGhlIHNhbXBsZSBub25jZQ=="],
        "user-agent":["recorded-client/1"],
    });
    let fixture = Fixture::with_exchange(source, false).await?;
    let (response, served) = fixture
        .send(
            "api.test",
            concat!(
                "GET /connect?room=one HTTP/1.1\r\nHost: api.test\r\nConnection: Upgrade\r\n",
                "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n",
                "Sec-WebSocket-Key: MDEyMzQ1Njc4OWFiY2RlZg==\r\nAccept: */*\r\n",
                "User-Agent: recorded-client/1\r\n\r\n",
            ),
        )
        .await?;
    served?;
    assert!(response.starts_with("HTTP/1.1 400"));
    assert!(response.ends_with("recorded body"));
    let status = fixture.control("session_status").await?;
    assert_eq!(status["session_events"]["complete"], true);
    Ok(())
}

#[tokio::test]
async fn managed_http_wire_accepts_a_header_difference_and_retains_repair_evidence() -> Result<()> {
    let uri = "/dependency?mode=stable";
    let fixture = Fixture::new(uri, None).await?;
    assert_eq!(
        fixture.control("session_policy_inference_preview").await?["ok"],
        false
    );

    let (delivered, served) = fixture
        .request("api.test", "GET", uri, "private-target", None)
        .await?;
    served?;
    assert!(delivered.starts_with("HTTP/1.1 200"));
    assert!(delivered.ends_with("recorded body"));

    let status = fixture.control("session_status").await?;
    assert_eq!(status["ok"], true);
    assert_eq!(status["session_events"]["complete"], true);
    let findings = &status["session_events"]["deferred_http_header_findings"];
    assert_eq!(findings["first_sequence"], fixture.sequence);
    assert_eq!(findings["count"], 1);
    assert_eq!(findings["retained"], 1);
    let evidence =
        std::fs::read_to_string(findings["evidence"].as_str().context("repair evidence")?)?;
    let entry: Value = serde_json::from_str(&evidence)?;
    assert_eq!(entry["sequence"], fixture.sequence);
    assert_eq!(entry["header"], "x-test-tag");
    assert!(!evidence.contains("private-"));
    assert_eq!(
        fixture.control("session_policy_inference_preview").await?["ok"],
        true
    );
    Ok(())
}

#[tokio::test]
async fn overlapping_http_requests_keep_the_response_for_their_exact_headers() -> Result<()> {
    let uri = "/dependency?mode=stable";
    let make_exchange = |sequence, tag, response: &str| {
        let mut event = http_exchange(sequence, uri, None);
        event["request_headers"]["x-test-tag"] = json!([tag]);
        event["response_body"] = json!(capture_body(response.as_bytes(), usize::MAX));
        event
    };
    let first = SEQUENCE;
    let second = first + 1;
    let stream = [
        (first, first, 0, EventKind::Request),
        (second, second, 227_000, EventKind::Request),
        (second + 1, second, 600_000, EventKind::ResponseEnd),
        (second + 2, first, 700_000, EventKind::ResponseEnd),
    ]
    .into_iter()
    .map(
        |(sequence, dependency_sequence, offset_micros, kind)| StreamEvent {
            source: SourceEvent {
                sequence,
                dependency_sequence,
                offset_micros,
                kind,
            },
            receipt_start: None,
        },
    )
    .collect();
    let fixture = Fixture::with_exchanges(
        vec![
            make_exchange(first, "first", "response for first"),
            make_exchange(second, "second", "response for second"),
        ],
        false,
        None,
        Some(stream),
    )
    .await?;

    let (mut early_client, early_task) = fixture.connect("api.test").await?;
    early_client
        .write_all(
            with_http_process_metadata(&format!(
                "GET {uri} HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\nX-Test-Tag: second\r\n\r\n"
            ))
            .as_bytes(),
        )
        .await?;
    let endpoint = Endpoint {
        host: "api.test".into(),
        port: 80,
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let state = fixture.runtime.state.lock().await;
            let session = state.session_events.as_ref().unwrap();
            assert_eq!(session.runtime.expected().unwrap().sequence, first);
            if !session
                .pending_requests
                .candidates(ProtocolId::new("http"), &endpoint, None, first as usize)
                .is_empty()
            {
                break;
            }
            drop(state);
            tokio::task::yield_now().await;
        }
    })
    .await
    .context("second request did not park at the first Source slot")?;
    let (response, served) = fixture
        .request("api.test", "GET", uri, "first", None)
        .await?;
    served?;
    assert!(response.ends_with("response for first"));
    let mut earlier_response = String::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        early_client.read_to_string(&mut earlier_response),
    )
    .await??;
    early_task.await??;
    assert!(earlier_response.ends_with("response for second"));
    let status = fixture.control("session_status").await?;
    assert_eq!(status["session_events"]["complete"], true);
    assert!(status["session_events"]["deferred_http_header_findings"].is_null());
    Ok(())
}

#[tokio::test]
async fn managed_http_uri_fallback_keeps_the_request_endpoint_and_method() -> Result<()> {
    let source = "/dependency/source-value?term=source-term&mode=stable";
    let target = "/dependency/target-value?mode=stable&term=target-term";
    for (method, source_body, target_body) in [
        ("GET", None, None),
        (
            "POST",
            Some(r#"{"localIp":"192.0.2.1"}"#),
            Some(r#"{"localIp":"192.0.2.21"}"#),
        ),
    ] {
        let fixture = Fixture::new(source, source_body).await?;
        let (delivered, served) = fixture
            .request("api.test", method, target, "private-source", target_body)
            .await?;
        assert!(served.is_err());
        assert!(!delivered.ends_with("recorded body"));
        let status = fixture.control("session_status").await?;
        let context = &status["session_events"]["failure"]["request_context"];
        let changes = &context["arrivals"][0]["byte_changes"]["positions"];
        let slots = changes
            .as_array()
            .with_context(|| format!("missing positions: {context}"))?
            .iter()
            .map(|p| p["slot"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert!(slots.contains(&"path_segment"), "{context}");
        assert!(slots.contains(&"query_parameter"), "{context}");
        assert_eq!(slots.contains(&"body"), method == "POST");
        for private in [
            "private-source",
            "192.0.2",
            "term",
            "target-value",
            "localIp",
        ] {
            assert!(!context.to_string().contains(private), "{context}");
        }

        assert!(
            fixture
                .runtime
                .state
                .lock()
                .await
                .policy_inferences()
                .is_empty()
        );
        let fixture = Fixture::new(source, source_body).await?;
        let (delivered, served) = fixture
            .request("api.test", method, source, "private-source", source_body)
            .await?;
        served?;
        assert!(delivered.ends_with("recorded body"));
        assert_eq!(
            fixture.control("session_status").await?["session_events"]["complete"],
            true
        );
    }
    for (endpoint, method) in [("foreign.test", "GET"), ("api.test", "POST")] {
        let fixture = Fixture::new(source, None).await?;
        let (delivered, served) = fixture
            .request(endpoint, method, target, "private-source", None)
            .await?;
        assert!(served.is_err());
        assert!(!delivered.ends_with("recorded body"));
        let status = fixture.control("session_status").await?;
        assert_eq!(status["session_events"]["matched"], 0);
        assert!(
            fixture
                .runtime
                .state
                .lock()
                .await
                .policy_inferences()
                .is_empty()
        );
    }
    Ok(())
}

#[tokio::test]
async fn reviewed_session_clock_query_is_not_an_identity() -> Result<()> {
    let reviewed = r#"
version: 2
request_matching:
  report-window:
    kind: http_query
    host: api.test
    port: 80
    method: GET
    path: /report
    exact_query: [start]
    session_timestamp_ms: {end: 100}
"#;
    let source = http_exchange(SEQUENCE, "/report?start=1&end=1700000000000", None);
    let rules = traffic_engine_config::config::reviewed_requests::decode(reviewed.as_bytes())?;
    rules["report-window"].validate_example(&source)?;
    let fixture = Fixture::with_exchanges(vec![source], true, Some(reviewed), None).await?;
    let (delivered, served) = fixture
        .request(
            "api.test",
            "GET",
            "/report?start=1&end=1700000000015",
            "private-source",
            None,
        )
        .await?;
    served?;
    assert!(delivered.ends_with("recorded body"));
    assert!(
        fixture
            .runtime
            .state
            .lock()
            .await
            .policy_inferences()
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn reviewed_http_query_rejects_a_different_business_filter() -> Result<()> {
    let reviewed = r#"
version: 2
request_matching:
  issue-labels:
    kind: http_query
    host: api.test
    port: 80
    method: GET
    path: /projects/*/issues
    exact_query: [labels]
"#;
    let source_uri = "/projects/group%2Fproject/issues?labels=completed&page=1";
    let source = http_exchange(SEQUENCE, source_uri, None);
    let inbox_uri = "/projects/group%2Fproject/issues?labels=inbox&page=1";
    let mut inbox = http_exchange(SEQUENCE + 2, inbox_uri, None);
    inbox["response_body"] = json!(capture_body(b"inbox body", usize::MAX));
    let rules = traffic_engine_config::config::reviewed_requests::decode(reviewed.as_bytes())?;
    rules["issue-labels"].validate_example(&source)?;
    let fixture = Fixture::with_exchanges(vec![source, inbox], true, Some(reviewed), None).await?;
    let (mut early, early_task) = fixture.connect("api.test").await?;
    early
        .write_all(with_http_process_metadata(&format!("GET {inbox_uri} HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\nX-Test-Tag: private-source\r\n\r\n")).as_bytes())
        .await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), early.read_u8())
            .await
            .is_err(),
        "the early inbox request must wait for its own Source exchange"
    );
    let (delivered, served) = fixture
        .request(
            "api.test",
            "GET",
            "/projects/group%2Fproject/issues?page=1&labels=completed",
            "private-source",
            None,
        )
        .await?;
    served?;
    assert!(delivered.ends_with("recorded body"));
    let mut early_response = String::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        early.read_to_string(&mut early_response),
    )
    .await??;
    early_task.await??;
    assert!(early_response.ends_with("inbox body"));
    let state = fixture.runtime.state.lock().await;
    assert!(state.policy_inferences().is_empty());
    Ok(())
}

fn http_exchange(sequence: u64, uri: &str, body: Option<&str>) -> Value {
    let epoch = Uuid::new_v4();
    let exchange = Uuid::new_v4();
    let capture = CaptureMetadata {
        transformations: Vec::new(),
        exchange_id: exchange,
        sequence,
        process_epoch: epoch,
        phase: CapturePhase::Runtime,
        observed_case: None,
        admitted_case: None,
        started_at: chrono::Utc::now(),
        protocol_ref: ProtocolRef::exchange("http", exchange),
        attribution: DependencyOwner::Startup {
            process_epoch: epoch,
            initialization_unit: "session".into(),
        },
        matched_rule_id: None,
        matched_rule_ids: Vec::new(),
        effect_index: 0,
        semantic_required: true,
    };
    let mut headers =
        json!({"host":["api.test"], "connection":["close"], "x-test-tag":["private-source"]});
    if let Some(body) = body {
        headers["content-type"] = json!(["application/json"]);
        headers["content-length"] = json!([body.len().to_string()]);
    }
    json!({
        "event_type":"http_exchange", "id":exchange, "scheme":"http",
        "authority":"api.test:80", "method":if body.is_some() {"POST"} else {"GET"}, "uri":uri,
        "observation":http_process_observation(),
        "request_headers":headers,
        "request_body":capture_body(body.unwrap_or_default().as_bytes(), usize::MAX), "response_status":200,
        "response_headers":{"content-type":["text/plain"]},
        "response_body":capture_body(b"recorded body", usize::MAX), "capture":capture
    })
}

#[tokio::test]
async fn managed_websocket_uses_stream_receipts_and_a_fresh_handshake() -> Result<()> {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
    let mut source = http_exchange(SEQUENCE, "/device", None);
    source["request_headers"] = json!({"host":["api.test"],"connection":["Upgrade"],"upgrade":["websocket"],
        "sec-websocket-version":["13"],"sec-websocket-key":["dGhlIHNhbXBsZSBub25jZQ=="]});
    source["response_status"] = json!(101);
    source["response_headers"] = json!({"connection":["Upgrade"],"upgrade":["websocket"],
        "sec-websocket-accept":["s3pPLMBiTxaQ9kYGzzhZRbK+xOo="]});
    source["response_body"] = json!(capture_body(&[0x82, 7, 8], usize::MAX));
    source["response_stream"] = json!({"version":2,"headers_ms":0,"chunks":[
        {"at_ms":1,"start":0,"end":2},{"at_ms":2,"start":2,"end":3}],"end_ms":3,"complete":true});
    let stream = [
        EventKind::Request,
        EventKind::ResponseHeadersStarted,
        EventKind::ResponseHeaders,
        EventKind::ResponsePartStarted,
        EventKind::ResponsePart,
        EventKind::ResponsePartStarted,
        EventKind::ResponsePart,
        EventKind::ResponseEndStarted,
        EventKind::ResponseEnd,
    ]
    .into_iter()
    .enumerate()
    .map(|(i, kind)| {
        let sequence = SEQUENCE + i as u64;
        StreamEvent {
            source: SourceEvent {
                sequence,
                dependency_sequence: SEQUENCE,
                offset_micros: i as u64,
                kind,
            },
            receipt_start: (i > 0 && i % 2 == 0).then_some(sequence - 1),
        }
    })
    .collect();
    let fixture = Fixture::with_exchanges(vec![source], false, None, Some(stream)).await?;
    let (socket, task) = fixture.connect("api.test").await?;
    let mut req = "ws://api.test/device".into_client_request()?;
    let meta = http_process_observation();
    req.headers_mut().insert(
        "x-traffic-e2e-request-meta",
        format!("- {} {}", meta.task_id, meta.operation_id).parse()?,
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut ws, _) = tokio_tungstenite::client_async(req, socket).await?;
        ws.send(Message::binary(vec![7])).await?;
        assert_eq!(ws.next().await.unwrap()?, Message::Close(None));
        let _ = ws.flush().await;
        task.await??;
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    assert_eq!(
        fixture.control("session_status").await?["session_events"]["complete"],
        true
    );
    Ok(())
}
