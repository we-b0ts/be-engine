mod concurrent_connections;
mod dynamic_ttl;
mod form_identity;
mod http_duplicate;
mod observation;
mod publish_echo;

use super::*;
use anyhow::{Context, Result};
use serde_json::json;
use traffic_model::{
    attribution::DependencyOwner,
    recording::{CaptureMetadata, CapturePhase, ProtocolRef},
};
use traffic_protocol::connection::ReplaySessionStep;
use traffic_replay::{
    EventKind, ReplaySource, SequenceBinding, SequenceRuntime, SourceEvent, StreamEvent,
};

use crate::replay::{
    ReplayProtocol, ReplayStreamTiming, ReplayTarget, session::Session, test_support::serve_native,
};

const FIRST: &[u8] = b"$1\r\na\r\n";
const SECOND: &[u8] = b"$1\r\nb\r\n";
const EMPTY_SCAN: &[u8] = b"*2\r\n$1\r\n0\r\n*0\r\n";
const CONFIRMED: &[u8] = b"*3\r\n$9\r\nsubscribe\r\n$6\r\nevents\r\n:1\r\n";

pub(super) struct Fixture {
    pub(super) directory: tempfile::TempDir,
    pub(super) runtime: ReplayRuntime,
    pub(super) timeline: std::sync::Arc<SequenceRuntime>,
    pub(super) primary_response_before_dependency: Option<usize>,
}

impl Fixture {
    pub(super) async fn new() -> Result<Self> {
        Self::load(false).await
    }

    pub(super) async fn load(with_policy: bool) -> Result<Self> {
        let directory = tempfile::tempdir()?;
        let local = directory.path().join(".traffic-e2e/local");
        let key = local.join(crate::test_support::LOCAL_ENCRYPTION_KEY_FROM_LOCAL);
        std::fs::create_dir_all(key.parent().unwrap())?;
        std::fs::write(key, crate::test_support::generate_encryption_key()?)?;
        let root = &local.join("recordings/fixture");
        let case = root.join("case");
        std::fs::create_dir_all(&case)?;
        std::fs::write(case.join("dependencies.jsonl"), "")?;
        super::super::write_test_recording_network_manifest(root);
        let address = "127.0.0.1:0".parse()?;
        let runtime = ReplayRuntime::load(
            MysqlReplayConfig {
                case_dir: root.into(),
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
        .await?;
        if with_policy {
            let path = directory.path().join(".traffic-e2e/policy.yaml");
            std::fs::write(
                &path,
                crate::config::SourceTrafficPolicyConfig::empty().render()?,
            )?;
            let policy = traffic_engine_verification::policy::runtime::ReplayPolicyRuntime::load_with_sources(
                &path, &Default::default(), false,
            )?;
            runtime
                .state
                .lock()
                .await
                .native
                .install_contracts(std::sync::Arc::new(policy.request_contracts))?;
        }
        let timeline = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        Ok(Self {
            directory,
            runtime,
            timeline,
            primary_response_before_dependency: None,
        })
    }

    async fn install(&self, records: Vec<(Value, ProtocolRef, EventKind)>) -> Result<()> {
        self.install_schedule(records, |stream| stream).await
    }

    async fn install_schedule(
        &self,
        records: Vec<(Value, ProtocolRef, EventKind)>,
        arrange: impl FnOnce(Vec<StreamEvent>) -> Vec<StreamEvent>,
    ) -> Result<()> {
        self.install_session_schedule(records, Some(ReplaySessionStep::InTransaction), arrange)
            .await
    }

    pub(super) async fn install_session_schedule(
        &self,
        records: Vec<(Value, ProtocolRef, EventKind)>,
        resultset_step: Option<ReplaySessionStep>,
        arrange: impl FnOnce(Vec<StreamEvent>) -> Vec<StreamEvent>,
    ) -> Result<()> {
        self.install_responses(
            records,
            resultset_step,
            |record| record["response"]["status"] == "resultset",
            arrange,
        )
        .await
    }

    async fn install_responses(
        &self,
        records: Vec<(Value, ProtocolRef, EventKind)>,
        resultset_step: Option<ReplaySessionStep>,
        has_headers: impl Fn(&Value) -> bool,
        arrange: impl FnOnce(Vec<StreamEvent>) -> Vec<StreamEvent>,
    ) -> Result<()> {
        let mut state = self.runtime.state.lock().await;
        state.active_case_id = None;
        state.stream_timing = Some(ReplayStreamTiming::Fast);
        state.native.prepare_event_session();
        let contracts = state.native.contracts.clone();
        state
            .native
            .configure_event_session_request_projection(Some(contracts.clone()));
        state.native.configure_streaming_contracts(contracts)?;
        state.native.core.enable_streaming()?;
        state.native.configure_session_identities(records.len())?;
        let epoch = Uuid::new_v4();
        let started_at = chrono::Utc::now();
        let local = self.directory.path().join(".traffic-e2e/local");
        let secrets = traffic_engine_replay::request_headers::SourceSecrets::new(&local);
        let mut stream = Vec::new();
        for (ordinal, (mut record, reference, kind)) in records.into_iter().enumerate() {
            if self.primary_response_before_dependency == Some(ordinal) {
                let sequence = stream.len() as u64 + 1;
                stream.push(event(sequence, 0, EventKind::PrimaryResponseHeaders, None));
            }
            let sequence = stream.len() as u64 + 1;
            record["timestamp"] = json!(started_at);
            record["capture"] = serde_json::to_value(CaptureMetadata {
                transformations: Vec::new(),
                exchange_id: Uuid::new_v4(),
                sequence,
                process_epoch: epoch,
                phase: CapturePhase::Runtime,
                observed_case: None,
                admitted_case: None,
                started_at,
                protocol_ref: reference,
                attribution: DependencyOwner::Startup {
                    process_epoch: epoch,
                    initialization_unit: "redis-fixture".into(),
                },
                matched_rule_id: None,
                matched_rule_ids: Vec::new(),
                effect_index: 0,
                semantic_required: true,
            })?;
            let streamed = has_headers(&record);
            state.native.register_scoped(
                &record,
                ReplaySource::Startup,
                None,
                ordinal,
                &mut Default::default(),
                &secrets,
                if streamed {
                    resultset_step.clone()
                } else {
                    None
                },
            )?;
            stream.push(event(sequence, sequence, kind, None));
            if streamed {
                stream.extend([
                    event(
                        sequence + 1,
                        sequence,
                        EventKind::ResponseHeadersStarted,
                        None,
                    ),
                    event(
                        sequence + 2,
                        sequence,
                        EventKind::ResponseHeaders,
                        Some(sequence + 1),
                    ),
                ]);
                let rows = record["response"]["rows"].as_array().map_or(0, Vec::len);
                for _ in 0..rows {
                    let start = stream.len() as u64 + 1;
                    stream.extend([
                        event(start, sequence, EventKind::ResponsePartStarted, None),
                        event(start + 1, sequence, EventKind::ResponsePart, Some(start)),
                    ]);
                }
            }
            let start = stream.len() as u64 + 1;
            stream.extend([
                event(start, sequence, EventKind::ResponseEndStarted, None),
                event(start + 1, sequence, EventKind::ResponseEnd, Some(start)),
            ]);
        }
        state.native.core.seal();
        self.timeline.push_stream(arrange(stream), true)?;
        state
            .native
            .core
            .lifecycle
            .sequence
            .attach_run(SequenceBinding::streaming_session(self.timeline.clone()));
        state.session_events = Some(Session::new(self.timeline.clone(), Duration::from_secs(2)));
        Ok(())
    }

    pub(super) async fn connect(&self) -> Result<(TcpStream, tokio::task::JoinHandle<Result<()>>)> {
        self.connect_host("redis.internal").await
    }

    async fn connect_host(
        &self,
        host: &str,
    ) -> Result<(TcpStream, tokio::task::JoinHandle<Result<()>>)> {
        let target = ReplayTarget {
            host: host.into(),
            port: 6379,
            fake_ip: "198.18.0.1".parse()?,
            protocol: ReplayProtocol::new(traffic_protocol::ProtocolId::new("redis")),
        };
        self.connect_target(target).await
    }

    async fn connect_target(
        &self,
        target: ReplayTarget,
    ) -> Result<(TcpStream, tokio::task::JoinHandle<Result<()>>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let client = TcpStream::connect(listener.local_addr()?).await?;
        let (server, _) = listener.accept().await?;
        let serving = tokio::spawn(serve_native(server, target, self.runtime.state.clone()));
        Ok((client, serving))
    }
}

fn event(
    sequence: u64,
    dependency_sequence: u64,
    kind: EventKind,
    receipt_start: Option<u64>,
) -> StreamEvent {
    StreamEvent {
        source: SourceEvent {
            sequence,
            dependency_sequence,
            kind,
            offset_micros: sequence,
        },
        receipt_start,
    }
}

pub(super) fn exchange(
    lane: Uuid,
    command: &str,
    args: &[&str],
    reply: &[u8],
    kind: &str,
) -> (Value, ProtocolRef, EventKind) {
    let mut record = redis_dependency(lane, 1, args[0], reply);
    record["command"] = json!(command);
    record["args"] = json!(
        args.iter()
            .map(|arg| capture_json(arg.as_bytes()))
            .collect::<Vec<_>>()
    );
    record["response_kind"] = json!(kind);
    (
        record,
        ProtocolRef::connection("redis", lane, 1),
        EventKind::Request,
    )
}

async fn receive(client: &mut TcpStream, expected: &[u8]) -> Result<()> {
    let mut frame = vec![0; expected.len()];
    tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut frame)).await??;
    assert_eq!(frame, expected);
    Ok(())
}

#[tokio::test]
async fn managed_stop_releases_unfinished_io_and_ignores_shutdown_requests() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture
        .install_schedule(
            vec![exchange(
                Uuid::new_v4(),
                "GET",
                &["before"],
                FIRST,
                "bulk_string",
            )],
            |requests| {
                vec![
                    requests[0],
                    event(2, 0, EventKind::SessionStop, None),
                    event(3, 1, EventKind::ResponseEndStarted, None),
                    event(4, 1, EventKind::ResponseEnd, Some(3)),
                    event(5, 0, EventKind::SessionSourceExit, None),
                ]
            },
        )
        .await?;
    let frontier = fixture
        .timeline
        .wait_for_frontier(2)
        .expect("GET is pending");
    let (mut socket, serving) = fixture.connect().await?;
    socket
        .write_all(&traffic_protocol_redis::encode_array(&[b"GET", b"before"]))
        .await?;
    tokio::time::timeout(Duration::from_secs(2), frontier.changed()).await?;
    let commit = |sequence| {
        let state = fixture.runtime.state.clone();
        async move {
            let request =
                serde_json::from_value(json!({"command":"session_commit", "sequence":sequence}))?;
            let result = crate::replay::session::control(&request, state).await;
            anyhow::ensure!(result["ok"] == true, "{result}");
            Ok::<_, anyhow::Error>(())
        }
    };
    commit(2).await?;
    let (mut late, late_task) = fixture.connect().await?;
    late.write_all(&traffic_protocol_redis::encode_array(&[
        b"GET",
        b"shutdown",
    ]))
    .await?;
    drop((socket, late));
    for task in [serving, late_task] {
        // Both native connections can be closed by the Stop boundary.
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await??;
    }
    commit(5).await?;
    assert!(fixture.timeline.complete());
    let state = fixture.runtime.state.lock().await;
    assert!(!state.snapshot_report().is_dirty());
    Ok(())
}

#[tokio::test]
async fn a_foreign_waiter_timing_out_reports_the_request_pending_on_the_expected_endpoint()
-> Result<()> {
    use traffic_protocol::{ProtocolId, connection::Endpoint};

    let fixture = Fixture::new().await?;
    fixture
        .install(vec![exchange(
            Uuid::new_v4(),
            "GET",
            &["a"],
            FIRST,
            "bulk_string",
        )])
        .await?;
    let (mut resource, resource_task) = fixture.connect().await?;
    let (mut foreign, foreign_task) = fixture.connect_host("other.internal").await?;
    let early = traffic_protocol_redis::encode_array(&[b"SET", b"b", b"v"]);
    resource.write_all(&early).await?;

    let endpoint = Endpoint {
        host: "redis.internal".into(),
        port: 6379,
    };
    let pending = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            {
                let mut state = fixture.runtime.state.lock().await;
                let session = state.session_events.as_mut().unwrap();
                if let Some(id) = session
                    .pending_requests
                    .first_for(ProtocolId::new("redis"), &endpoint)
                {
                    // The original waiter already captured its two-second deadline.
                    session.no_progress_timeout = Duration::from_millis(1);
                    break id;
                }
            }
            tokio::task::yield_now().await;
        }
    })
    .await?;
    foreign.write_all(&early).await?;
    tokio::time::timeout(Duration::from_secs(1), foreign.read(&mut [0; 1])).await??;
    let state = fixture.runtime.state.lock().await;
    let failure = &json!(state.session_events.as_ref().unwrap().report())["failure"];
    assert_eq!(failure["expected"]["sequence"], 1);
    assert_eq!(
        failure["reason"],
        "next recorded dependency request timed out"
    );
    assert_eq!(failure["target_observation_id"], pending.to_string());
    assert_eq!(failure["observation_role"], "pending_request");
    assert!(failure.get("later_source_seq").is_none());
    drop(state);
    drop((resource, foreign));
    let _ = resource_task.await?;
    let _ = foreign_task.await?;
    Ok(())
}

#[tokio::test]
async fn a_fifo_prefix_replies_on_its_own_socket_before_the_next_dependent_get() -> Result<()> {
    let fixture = Fixture::load(true).await?;
    let get_lane = Uuid::new_v4();
    let mut get2 = exchange(get_lane, "GET", &["second"], SECOND, "bulk_string");
    get2.0["sequence"] = json!(2);
    get2.1 = ProtocolRef::connection("redis", get_lane, 2);
    fixture
        .install_schedule(
            vec![
                exchange(get_lane, "GET", &["first"], FIRST, "bulk_string"),
                get2,
                exchange(Uuid::new_v4(), "INCR", &["counter"], b":1\r\n", "integer"),
                exchange(
                    Uuid::new_v4(),
                    "SET",
                    &["lease", "recorded-token"],
                    b"+OK\r\n",
                    "simple_string",
                ),
                exchange(Uuid::new_v4(), "INCR", &["other"], b":2\r\n", "integer"),
            ],
            |s| {
                vec![
                    s[0],
                    s[1],
                    s[2],
                    s[3],
                    s[6],
                    s[9],
                    event(11, 4, EventKind::ResponseEndStarted, None),
                    event(12, 4, EventKind::ResponseEnd, Some(11)),
                    s[12],
                    event(14, 7, EventKind::ResponseEndStarted, None),
                    event(15, 7, EventKind::ResponseEnd, Some(14)),
                    event(16, 10, EventKind::ResponseEndStarted, None),
                    event(17, 10, EventKind::ResponseEnd, Some(16)),
                    event(18, 13, EventKind::ResponseEndStarted, None),
                    event(19, 13, EventKind::ResponseEnd, Some(18)),
                ]
            },
        )
        .await?;
    let (mut other, other_task) = fixture.connect().await?;
    let (mut pooled, pooled_task) = fixture.connect().await?;
    let incr = traffic_protocol_redis::encode_array(&[b"INCR", b"counter"]);
    other
        .write_all(&traffic_protocol_redis::encode_array(&[b"INCR", b"other"]))
        .await?;
    let set = traffic_protocol_redis::encode_array(&[b"SET", b"lease", b"target-token"]);
    pooled.write_all(&[incr, set].concat()).await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(25), pooled.read_u8())
            .await
            .is_err()
    );
    pooled
        .write_all(&traffic_protocol_redis::encode_array(&[b"GET", b"first"]))
        .await?;
    receive(&mut pooled, b":1\r\n")
        .await
        .context("same-socket increment")?;
    receive(&mut pooled, b"+OK\r\n")
        .await
        .context("generated lease token")?;
    receive(&mut pooled, FIRST).await.context("expected GET")?;
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 4);
    assert!(
        tokio::time::timeout(Duration::from_millis(25), other.read_u8())
            .await
            .is_err()
    );
    request(&mut pooled, &["GET", "second"], SECOND).await;
    receive(&mut other, b":2\r\n").await?;
    drop((pooled, other));
    pooled_task.await??;
    other_task.await??;
    assert!(fixture.timeline.complete());
    Ok(())
}

#[tokio::test]
async fn the_fifo_anchor_can_be_a_write_with_a_later_recorded_reply() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture
        .install_schedule(
            vec![
                exchange(
                    Uuid::new_v4(),
                    "SET",
                    &["lease", "v"],
                    b"+OK\r\n",
                    "simple_string",
                ),
                exchange(Uuid::new_v4(), "GET", &["after"], SECOND, "bulk_string"),
                exchange(Uuid::new_v4(), "INCR", &["counter"], b":1\r\n", "integer"),
            ],
            |s| {
                vec![
                    s[0],
                    s[3],
                    s[6],
                    event(8, 1, EventKind::ResponseEndStarted, None),
                    event(9, 1, EventKind::ResponseEnd, Some(8)),
                    event(10, 4, EventKind::ResponseEndStarted, None),
                    event(11, 4, EventKind::ResponseEnd, Some(10)),
                    event(12, 7, EventKind::ResponseEndStarted, None),
                    event(13, 7, EventKind::ResponseEnd, Some(12)),
                ]
            },
        )
        .await?;
    let (mut client, serving) = fixture.connect().await?;
    client
        .write_all(
            &[
                traffic_protocol_redis::encode_array(&[b"INCR", b"counter"]),
                traffic_protocol_redis::encode_array(&[b"SET", b"lease", b"v"]),
            ]
            .concat(),
        )
        .await?;
    receive(&mut client, b":1\r\n+OK\r\n").await?;
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 4);
    request(&mut client, &["GET", "after"], SECOND).await;
    drop(client);
    serving.await??;
    assert!(fixture.timeline.complete());
    Ok(())
}

#[tokio::test]
async fn stalled_identical_requests_on_two_connections_use_separate_source_slots() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture
        .install(vec![
            exchange(
                Uuid::new_v4(),
                "SET",
                &["counter", "0"],
                b"+OK\r\n",
                "simple_string",
            ),
            exchange(Uuid::new_v4(), "INCR", &["counter"], b":1\r\n", "integer"),
            exchange(Uuid::new_v4(), "INCR", &["counter"], b":2\r\n", "integer"),
        ])
        .await?;
    let (mut left, left_task) = fixture.connect().await?;
    let (mut right, right_task) = fixture.connect().await?;
    let increment = traffic_protocol_redis::encode_array(&[b"INCR", b"counter"]);
    tokio::try_join!(left.write_all(&increment), right.write_all(&increment))?;
    let (mut a, mut b) = ([0; 4], [0; 4]);
    tokio::time::timeout(Duration::from_secs(1), async {
        tokio::try_join!(left.read_exact(&mut a), right.read_exact(&mut b))
    })
    .await??;
    let mut replies = [a, b];
    replies.sort();
    assert_eq!(replies, [*b":1\r\n", *b":2\r\n"]);
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 1);

    let (mut writer, writer_task) = fixture.connect().await?;
    request(&mut writer, &["SET", "counter", "0"], b"+OK\r\n").await;
    drop((left, right, writer));
    left_task.await??;
    right_task.await??;
    writer_task.await??;
    assert!(fixture.timeline.complete());
    Ok(())
}

#[tokio::test]
async fn one_pipelined_connection_replays_two_source_lanes_across_a_pubsub_push() -> Result<()> {
    let fixture = Fixture::new().await?;
    let subscriber = Uuid::new_v4();
    let notification = traffic_protocol_redis::encode_array(&[b"message", b"events", b"hello"]);
    let notification_id = Uuid::new_v4();
    let notification_ref = ProtocolRef::new(
        "redis",
        json!({
            "exchange_id": notification_id,
            "after": ProtocolRef::connection("redis", subscriber, 1),
        }),
    )?;
    fixture
        .install(vec![
            exchange(subscriber, "SUBSCRIBE", &["events"], CONFIRMED, "array"),
            exchange(
                Uuid::new_v4(),
                "GET",
                &["lease:first"],
                FIRST,
                "bulk_string",
            ),
            (
                json!({
                    "id": notification_id, "event_type": "redis_pub_sub_push",
                    "connection_id": subscriber, "subscription_sequence": 1,
                    "target_host": "redis.internal", "target_port": 6379,
                    "database": 0, "duration_ms": 0, "notification_kind": "message",
                    "replay_safe": true, "response": capture_json(&notification),
                }),
                notification_ref,
                EventKind::Message,
            ),
            exchange(
                Uuid::new_v4(),
                "GET",
                &["lease:second"],
                SECOND,
                "bulk_string",
            ),
        ])
        .await?;
    let (mut subscriber, subscription) = fixture.connect().await?;
    request(&mut subscriber, &["SUBSCRIBE", "events"], CONFIRMED).await;
    let (mut pooled, serving) = fixture.connect().await?;
    let pipeline = [
        traffic_protocol_redis::encode_array(&[b"GET", b"lease:second"]),
        traffic_protocol_redis::encode_array(&[b"GET", b"lease:first"]),
    ]
    .concat();
    pooled.write_all(&pipeline).await?;
    receive(&mut pooled, SECOND).await?;
    receive(&mut pooled, FIRST).await?;
    receive(&mut subscriber, &notification).await?;
    if let Some(wait) = fixture.timeline.wait_for_frontier(u64::MAX) {
        tokio::time::timeout(Duration::from_secs(1), wait.changed()).await?;
    }
    assert!(fixture.timeline.complete());
    drop(pooled);
    drop(subscriber);
    serving.await??;
    subscription.await??;
    Ok(())
}

#[tokio::test]
async fn an_exact_read_waits_at_a_source_write_barrier() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture
        .install(vec![
            exchange(
                Uuid::new_v4(),
                "GET",
                &["lease:first"],
                FIRST,
                "bulk_string",
            ),
            exchange(
                Uuid::new_v4(),
                "SET",
                &["lease:second", "b"],
                b"+OK\r\n",
                "simple_string",
            ),
            exchange(
                Uuid::new_v4(),
                "GET",
                &["lease:second"],
                SECOND,
                "bulk_string",
            ),
        ])
        .await?;
    let (mut early, early_serving) = fixture.connect().await?;
    early
        .write_all(&traffic_protocol_redis::encode_array(&[
            b"GET",
            b"lease:second",
        ]))
        .await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(50), early.read_u8())
            .await
            .is_err()
    );
    let (mut regular, regular_serving) = fixture.connect().await?;
    request(&mut regular, &["GET", "lease:first"], FIRST).await;
    request(&mut regular, &["SET", "lease:second", "b"], b"+OK\r\n").await;
    receive(&mut early, SECOND).await?;
    drop(early);
    drop(regular);
    early_serving.await??;
    regular_serving.await??;
    assert!(fixture.timeline.complete());
    Ok(())
}

#[tokio::test]
async fn a_pooled_read_can_cross_its_source_lane_and_disjoint_key_writes() -> Result<()> {
    for (command, arguments, expected, kind) in [
        ("GET", &["online:second"][..], SECOND, "bulk_string"),
        ("HSCAN", &["inbox:second", "0"][..], EMPTY_SCAN, "array"),
    ] {
        let fixture = Fixture::new().await?;
        let lane = Uuid::new_v4();
        let first = exchange(lane, "GET", &["online:first"], FIRST, "bulk_string");
        let mut later = exchange(lane, command, arguments, expected, kind);
        later.0["sequence"] = json!(2);
        later.1 = ProtocolRef::connection("redis", lane, 2);
        fixture
            .install(vec![
                first,
                exchange(
                    Uuid::new_v4(),
                    "SET",
                    &["lock:resource", "held"],
                    b"+OK\r\n",
                    "simple_string",
                ),
                later,
            ])
            .await?;
        let (mut pooled, serving) = fixture.connect().await?;
        let request_args: Vec<_> = std::iter::once(command)
            .chain(arguments.iter().copied())
            .map(str::as_bytes)
            .collect();
        let pipeline = [
            traffic_protocol_redis::encode_array(&request_args),
            traffic_protocol_redis::encode_array(&[b"GET", b"online:first"]),
        ]
        .concat();
        pooled.write_all(&pipeline).await?;
        receive(&mut pooled, expected).await?;
        receive(&mut pooled, FIRST).await?;
        let (mut writer, writing) = fixture.connect().await?;
        request(&mut writer, &["SET", "lock:resource", "held"], b"+OK\r\n").await;
        if let Some(wait) = fixture.timeline.wait_for_frontier(u64::MAX) {
            tokio::time::timeout(Duration::from_secs(1), wait.changed()).await?;
        }
        assert!(fixture.timeline.complete());
        drop(pooled);
        drop(writer);
        serving.await??;
        writing.await??;
    }
    Ok(())
}

#[tokio::test]
async fn a_fifo_read_waits_for_its_anchor_and_leaves_other_protocols_at_the_source_frontier()
-> Result<()> {
    for sql in [
        "SELECT id FROM items WHERE id = 7",
        "SELECT id FROM items WHERE id = 7 FOR UPDATE",
    ] {
        let fixture = Fixture::new().await?;
        let connection = Uuid::new_v4();
        let mysql = (
            json!({
                "event_type":"mysql_exchange", "capture_complete":true, "outcome":"response",
                "connection_id":connection, "query_sequence":1,
                "target_host":"mysql.test", "target_port":3306,
                "database":"app", "username":"reader", "command":"COM_QUERY",
                "sql":sql, "server_status_before":1,
                "response":{
                    "status":"resultset", "server_status":1,
                    "columns":[{"name":"id","family":"integer","sql_type":"INT","column_type_code":3}],
                    "rows":[], "row_count":0,
                },
            }),
            ProtocolRef::connection("mysql", connection, 1),
            EventKind::Request,
        );
        let http_id = Uuid::new_v4();
        let http = (
            json!({
                "id":http_id, "event_type":"http_exchange", "scheme":"http",
                "authority":"api.test:80", "method":"POST", "uri":"/messages",
                "observation":crate::replay::test_support::http_process_observation(),
                "request_headers":{}, "request_body":capture_json(b""),
                "response_status":200, "response_headers":{},
                "response_body":capture_json(b"accepted"),
            }),
            ProtocolRef::exchange("http", http_id),
            EventKind::Request,
        );
        let mut records = vec![
            exchange(
                Uuid::new_v4(),
                "GET",
                &["lease:first"],
                FIRST,
                "bulk_string",
            ),
            mysql,
            http,
            exchange(
                Uuid::new_v4(),
                "PUBLISH",
                &["events", "payload"],
                b":0\r\n",
                "integer",
            ),
        ];
        records.extend((0..350).map(|_| {
            exchange(
                Uuid::new_v4(),
                "HSCAN",
                &["unrelated", "0"],
                EMPTY_SCAN,
                "array",
            )
        }));
        records.push(exchange(
            Uuid::new_v4(),
            "GET",
            &["lease:second"],
            SECOND,
            "bulk_string",
        ));
        fixture
            .install_schedule(records, |mut stream| {
                for event in &mut stream {
                    event.source.offset_micros = 500 * event.source.sequence;
                }
                stream
            })
            .await?;
        let (mut early, serving) = fixture.connect().await?;
        early
            .write_all(&traffic_protocol_redis::encode_array(&[
                b"GET",
                b"lease:second",
            ]))
            .await?;
        assert!(
            tokio::time::timeout(Duration::from_millis(25), early.read_u8())
                .await
                .is_err()
        );
        assert_eq!(fixture.timeline.progress().matched, 0);
        early
            .write_all(&traffic_protocol_redis::encode_array(&[
                b"GET",
                b"lease:first",
            ]))
            .await?;
        receive(&mut early, SECOND).await?;
        receive(&mut early, FIRST).await?;
        assert_eq!(fixture.timeline.expected().unwrap().sequence, 4);
        drop(early);
        serving.await??;
    }
    Ok(())
}

#[tokio::test]
async fn an_admitted_read_replies_before_a_pipelined_request_can_reach_the_server() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture
        .install_schedule(
            vec![
                exchange(
                    Uuid::new_v4(),
                    "GET",
                    &["lease:first"],
                    FIRST,
                    "bulk_string",
                ),
                exchange(
                    Uuid::new_v4(),
                    "GET",
                    &["lease:second"],
                    SECOND,
                    "bulk_string",
                ),
            ],
            |stream| {
                vec![
                    stream[0],
                    stream[3],
                    event(5, 1, EventKind::ResponseEndStarted, None),
                    event(6, 1, EventKind::ResponseEnd, Some(5)),
                    event(7, 4, EventKind::ResponseEndStarted, None),
                    event(8, 4, EventKind::ResponseEnd, Some(7)),
                ]
            },
        )
        .await?;
    let (mut pooled, serving) = fixture.connect().await?;
    let pipeline = [
        traffic_protocol_redis::encode_array(&[b"GET", b"lease:first"]),
        traffic_protocol_redis::encode_array(&[b"GET", b"lease:second"]),
    ]
    .concat();
    pooled.write_all(&pipeline).await?;
    receive(&mut pooled, FIRST).await?;
    receive(&mut pooled, SECOND).await?;
    drop(pooled);
    serving.await??;
    assert!(fixture.timeline.complete());
    Ok(())
}

#[tokio::test]
async fn an_admitted_read_rechecks_after_a_source_write_completes() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture
        .install_schedule(
            vec![
                exchange(
                    Uuid::new_v4(),
                    "GET",
                    &["lease:first"],
                    FIRST,
                    "bulk_string",
                ),
                exchange(
                    Uuid::new_v4(),
                    "SET",
                    &["lease:first", "b"],
                    b"+OK\r\n",
                    "simple_string",
                ),
                exchange(
                    Uuid::new_v4(),
                    "GET",
                    &["lease:second"],
                    SECOND,
                    "bulk_string",
                ),
            ],
            |stream| {
                vec![
                    stream[0],
                    stream[3],
                    stream[4],
                    stream[5],
                    stream[6],
                    event(8, 1, EventKind::ResponseEndStarted, None),
                    event(9, 1, EventKind::ResponseEnd, Some(8)),
                    event(10, 7, EventKind::ResponseEndStarted, None),
                    event(11, 7, EventKind::ResponseEnd, Some(10)),
                ]
            },
        )
        .await?;
    let (mut pooled, serving) = fixture.connect().await?;
    let pipeline = [
        traffic_protocol_redis::encode_array(&[b"GET", b"lease:first"]),
        traffic_protocol_redis::encode_array(&[b"GET", b"lease:second"]),
    ]
    .concat();
    pooled.write_all(&pipeline).await?;
    if let Some(wait) = fixture.timeline.wait_for_frontier(4) {
        tokio::time::timeout(Duration::from_secs(1), wait.changed()).await?;
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), pooled.read_u8())
            .await
            .is_err()
    );
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 4);
    let (mut writer, writing) = fixture.connect().await?;
    request(&mut writer, &["SET", "lease:first", "b"], b"+OK\r\n").await;
    receive(&mut pooled, FIRST).await?;
    receive(&mut pooled, SECOND).await?;
    drop(pooled);
    drop(writer);
    serving.await??;
    writing.await??;
    assert!(fixture.timeline.complete());
    Ok(())
}

mod request_arbitration;
