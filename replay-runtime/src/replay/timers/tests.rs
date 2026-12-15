mod generated;
mod learned;

use super::super::{
    ReplayControlRequest, ReplayRuntime, session, write_test_recording_network_manifest,
};
use super::transport::{Completion, Outcome, read_frame, write_frame};
use super::*;
use crate::ReplayConfig;
use anyhow::Result;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::timeout;
use traffic_replay::{EventKind, SourceEvent};

struct Fixture {
    _dir: tempfile::TempDir,
    runtime: ReplayRuntime,
    sequence: Arc<SequenceRuntime>,
    client: BufReader<UnixStream>,
    server: tokio::task::JoinHandle<Result<()>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn replay_config(root: &Path, case_dir: PathBuf) -> ReplayConfig {
    ReplayConfig {
        case_dir,
        selected_case_ids: vec![],
        dns_listen: "127.0.0.1:0".parse().unwrap(),
        tcp_listen: "127.0.0.1:0".parse().unwrap(),
        fake_cidr: "198.18.0.0/15".into(),
        report_path: None,
        session_path: None,
        control_socket_path: None,
        ca_cert_path: Some(root.join("ca.pem")),
        ca_key_path: Some(root.join("ca-key.pem")),
        policy_path: None,
        http_ignore_query_params: vec![],
        process_owned_dependencies: vec![],
        allowed_unused_http: None,
    }
}

#[tokio::test]
async fn session_loads_its_timer_plan_with_default_or_recorded_case_timing() {
    use crate::replay::{ReplayLifecycleConfig, ReplayStreamTiming};

    let dir = tempfile::tempdir().unwrap();
    let timer = ReplayTimerConfig {
        plan_path: Some(dir.path().join("timers.json")),
        socket_path: dir.path().join("timers.sock"),
    };
    tokio::fs::write(
        timer.plan_path.as_ref().unwrap(),
        br#"{"cases":{"session":[{"site":"shutdown","stream":"source","occurrence":1,"consumed_through":0,"before_event":50}]}}"#,
    )
    .await
    .unwrap();
    for stream_timing in [None, Some(ReplayStreamTiming::Recorded)] {
        let lifecycle = ReplayLifecycleConfig {
            stream_timing,
            ..Default::default()
        };
        let config = replay_config(dir.path(), dir.path().to_owned());
        let error = crate::run_session_replay(config.clone(), lifecycle, None, Some(timer.clone()))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "session Replay requires a control socket"
        );

        let error =
            crate::run_replay_with_timer_config(config, lifecycle, None, Some(timer.clone()))
                .await
                .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Replay timers require fast stream timing"
        );
    }
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let case_dir = dir.path().join("case");
        tokio::fs::create_dir(&case_dir).await.unwrap();
        tokio::fs::write(case_dir.join("dependencies.jsonl"), "")
            .await
            .unwrap();
        write_test_recording_network_manifest(&case_dir);
        let runtime = ReplayRuntime::load(
            replay_config(dir.path(), case_dir),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .await
        .unwrap();
        let config = ReplayTimerConfig {
            plan_path: Some(dir.path().join("timers.json")),
            socket_path: dir.path().join("timers.sock"),
        };
        let case = runtime.state.lock().await.active_case_id.clone().unwrap();
        tokio::fs::write(
            config.plan_path.as_ref().unwrap(),
            serde_json::json!({ "cases": { (case.clone()): [{
                "site": "flush", "stream": "sse", "occurrence": 1,
                "consumed_through": 1, "before_request": 30
            }] } })
            .to_string(),
        )
        .await
        .unwrap();
        let plan = SequencePlan::compile(
            [
                (10, 1, EventKind::Request),
                (20, 1, EventKind::ResponsePart),
                (30, 2, EventKind::Request),
                (40, 2, EventKind::ResponseEnd),
                (50, 1, EventKind::ResponsePart),
                (60, 1, EventKind::ResponseEnd),
            ]
            .into_iter()
            .map(|(sequence, dependency_sequence, kind)| SourceEvent {
                sequence,
                dependency_sequence,
                kind,
                offset_micros: sequence,
            }),
        )
        .unwrap();
        let sequence = {
            let mut state = runtime.state.lock().await;
            state.timers = Timers::load(&config).await.unwrap();
            state.timers.validate_case(&case, Some(&plan)).unwrap();
            Arc::make_mut(state.case_execution_plans.get_mut(&case).unwrap()).sequence = Some(plan);
            state.activate_sequence(Some(&case));
            state.active_sequence.clone().unwrap()
        };
        let listener = Listener::bind(&config.socket_path).unwrap();
        let server = tokio::spawn(listener.run(runtime.state.clone()));
        let client = BufReader::new(UnixStream::connect(&config.socket_path).await.unwrap());
        Self {
            _dir: dir,
            runtime,
            sequence,
            client,
            server,
        }
    }

    async fn for_session(
        checkpoints: Vec<serde_json::Value>,
        events: &[(u64, u64, EventKind)],
    ) -> Self {
        Self::for_session_with_decisions(checkpoints, vec![], vec![], events).await
    }
    async fn for_session_with_decisions(
        checkpoints: Vec<serde_json::Value>,
        learned: Vec<serde_json::Value>,
        inferred: Vec<serde_json::Value>,
        events: &[(u64, u64, EventKind)],
    ) -> Self {
        let mut fixture = Self::new().await;
        let config = ReplayTimerConfig {
            plan_path: (!checkpoints.is_empty() || !learned.is_empty() || !inferred.is_empty())
                .then(|| fixture._dir.path().join("session-timers.json")),
            socket_path: fixture._dir.path().join("timers.sock"),
        };
        if let Some(path) = &config.plan_path {
            let mut cases = serde_json::Map::new();
            if !checkpoints.is_empty() {
                cases.insert(
                    session::TIMER_SCOPE.into(),
                    serde_json::Value::Array(checkpoints),
                );
            }
            tokio::fs::write(
                path,
                serde_json::json!({ "cases": cases, "learned": learned, "inferred": inferred })
                    .to_string(),
            )
            .await
            .unwrap();
        }
        let plan =
            SequencePlan::compile(events.iter().map(|&(sequence, dependency_sequence, kind)| {
                SourceEvent {
                    sequence,
                    dependency_sequence,
                    kind,
                    offset_micros: sequence,
                }
            }))
            .unwrap();
        let mut state = fixture.runtime.state.lock().await;
        state.timers = Timers::load(&config).await.unwrap();
        state
            .timers
            .validate_session(session::TIMER_SCOPE, &plan)
            .unwrap();
        state.timers.activate(Some(session::TIMER_SCOPE));
        fixture.sequence = SequenceRuntime::with_session_timing(
            plan,
            Some(Duration::ZERO),
            state.timers.event_gates(session::TIMER_SCOPE),
        );
        state.session_events = Some(session::Session::new(
            fixture.sequence.clone(),
            Duration::from_secs(2),
        ));
        drop(state);
        fixture
    }

    async fn awaiting_cancellation() -> Self {
        let mut fixture = Self::for_session(
            vec![serde_json::json!({
                "site": "probe", "stream": "sse", "occurrence": 1,
                "consumed_through": 0, "cancel_before_event": 50
            })],
            &[
                (10, 0, EventKind::SessionSourceStart),
                (20, 0, EventKind::PrimaryRequest),
                (30, 30, EventKind::Message),
                (40, 30, EventKind::ResponseEnd),
                (50, 0, EventKind::PrimaryResponseEnd),
            ],
        )
        .await;
        fixture.sequence.commit_driver(10).unwrap();
        fixture.sequence.commit_driver(20).unwrap();
        let mut registered = fixture
            .runtime
            .state
            .lock()
            .await
            .timers
            .receipts
            .subscribe();
        fixture.register("probe", 0).await;
        timeout(Duration::from_secs(2), registered.changed())
            .await
            .unwrap()
            .unwrap();
        let push = fixture.sequence.admit(30).unwrap();
        push.wait_delivery(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        push.publish().unwrap();
        fixture
    }

    async fn register(&mut self, site: &str, consumed_through: u64) {
        self.register_delay(site, consumed_through, None).await;
    }

    async fn register_delay(
        &mut self,
        site: &str,
        consumed_through: u64,
        delay_micros: Option<u64>,
    ) {
        let state = self.runtime.state.lock().await;
        let case_id = if state.session_events.is_some() {
            session::TIMER_SCOPE.to_owned()
        } else {
            state.active_case_id.clone().unwrap()
        };
        drop(state);
        write_frame(
            self.client.get_mut(),
            &Registration {
                version: 1,
                case_id,
                site: site.into(),
                stream: "sse".into(),
                occurrence: 1,
                consumed_through,
                delay_micros,
            },
        )
        .await
        .unwrap();
    }

    async fn replace_client(&mut self) -> BufReader<UnixStream> {
        let next = UnixStream::connect(self._dir.path().join("timers.sock"))
            .await
            .unwrap();
        std::mem::replace(&mut self.client, BufReader::new(next))
    }

    async fn outcome(&mut self) -> Outcome {
        timeout(Duration::from_secs(2), read_frame(&mut self.client))
            .await
            .unwrap()
            .unwrap()
    }
}

#[tokio::test]
async fn timer_wakes_at_the_existing_frontier_and_releases_only_the_real_request() {
    let mut fixture = Fixture::new().await;
    fixture.register("flush", 1).await;
    let wait = Duration::from_millis(20);
    assert!(
        timeout(wait, read_frame::<Outcome>(&mut fixture.client))
            .await
            .is_err()
    );
    let stream = fixture.sequence.admit(1).unwrap();
    let finish_by = Instant::now() + Duration::from_secs(2);
    stream.wait_delivery(finish_by).await.unwrap();
    stream.publish().unwrap();

    assert_eq!(fixture.outcome().await, Outcome::Wake);
    assert!(fixture.sequence.admit(2).is_err());
    assert!(
        timeout(wait, stream.wait_delivery(finish_by))
            .await
            .is_err()
    );

    let mut changed = fixture.sequence.subscribe();
    write_frame(fixture.client.get_mut(), &Completion::End)
        .await
        .unwrap();
    timeout(Duration::from_secs(2), changed.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fixture.sequence.expected().unwrap().sequence, 30);
    let flush = fixture.sequence.admit(2).unwrap();
    assert!(fixture.sequence.admit(2).is_err());
    flush.wait_delivery(finish_by).await.unwrap();
    flush.publish().unwrap();
    stream.wait_delivery(finish_by).await.unwrap();
    stream.publish().unwrap();
    stream.wait_delivery(finish_by).await.unwrap();
    stream.publish().unwrap();
    assert!(fixture.sequence.complete());

    let state = fixture.runtime.state.lock().await;
    let events = state.timers.events();
    assert_eq!(
        serde_json::to_value(&events[0]).unwrap()["before_request"],
        30
    );
    assert_eq!(
        events.iter().map(|event| event.kind).collect::<Vec<_>>(),
        [
            TimerEventKind::Start,
            TimerEventKind::Wake,
            TimerEventKind::End
        ]
    );
    assert!(
        events
            .windows(2)
            .all(|events| events[0].offset_micros <= events[1].offset_micros)
    );
}

#[tokio::test]
async fn a_managed_timer_survives_the_single_case_wall_clock_limit() {
    let mut fixture = Fixture::for_session(
        vec![serde_json::json!({
            "site": "archive", "stream": "sse", "occurrence": 1, "consumed_through": 0,
            "before_request": 30
        })],
        &[
            (10, 0, EventKind::SessionSourceStart),
            (20, 0, EventKind::SessionReady),
            (30, 30, EventKind::Request),
            (40, 30, EventKind::ResponseEnd),
        ],
    )
    .await;
    fixture.sequence.commit_driver(10).unwrap();
    fixture
        .register_delay("archive", 0, Some(120_000_000))
        .await;
    timeout(Duration::from_secs(2), async {
        while fixture
            .runtime
            .state
            .lock()
            .await
            .timers
            .events()
            .is_empty()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    tokio::time::pause();
    tokio::time::advance(super::super::FAST_CASE_TIMEOUT + Duration::from_secs(5)).await;
    tokio::time::resume();
    fixture.sequence.commit_driver(20).unwrap();
    assert_eq!(fixture.outcome().await, Outcome::Wake);
    assert!(fixture.sequence.event_is_gated(30));
    let mut changed = fixture.sequence.subscribe();
    write_frame(fixture.client.get_mut(), &Completion::End)
        .await
        .unwrap();
    timeout(Duration::from_secs(2), async {
        while fixture.sequence.event_is_gated(30) {
            changed.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    let request = fixture.sequence.admit(30).unwrap();
    request
        .wait_delivery(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    request.publish().unwrap();
    assert!(fixture.sequence.complete());
}

#[tokio::test]
async fn session_without_stop_verifies_its_explicit_exit_wake() {
    let mut fixture = Fixture::for_session(
        vec![serde_json::json!({
            "site": "exit", "stream": "sse", "occurrence": 1,
            "consumed_through": 0, "before_event": 50
        })],
        &[
            (10, 0, EventKind::SessionSourceStart),
            (20, 0, EventKind::SessionReady),
            (30, 30, EventKind::Message),
            (40, 30, EventKind::ResponseEnd),
            (50, 0, EventKind::SessionSourceExit),
        ],
    )
    .await;
    fixture.sequence.commit_driver(10).unwrap();
    fixture.sequence.commit_driver(20).unwrap();
    fixture.register("exit", 0).await;

    let wait: ReplayControlRequest = serde_json::from_value(serde_json::json!({
        "command": "session_wait", "sequence": 50
    }))
    .unwrap();
    let state = fixture.runtime.state.clone();
    let mut driver = tokio::spawn(async move { session::control(&wait, state).await });
    let push = fixture.sequence.admit(30).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    push.wait_delivery(deadline).await.unwrap();
    let short_wait = Duration::from_millis(20);
    assert!(
        timeout(short_wait, read_frame::<Outcome>(&mut fixture.client))
            .await
            .is_err()
    );

    push.publish().unwrap();
    assert_eq!(fixture.outcome().await, Outcome::Wake);
    assert!(timeout(short_wait, &mut driver).await.is_err());
    assert!(fixture.sequence.commit_driver(50).is_err());
    assert_eq!(fixture.sequence.progress().last_sequence, Some(40));

    write_frame(fixture.client.get_mut(), &Completion::End)
        .await
        .unwrap();
    let response = timeout(Duration::from_secs(2), driver)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response["ok"], true);
    assert!(!fixture.sequence.complete());
    fixture.sequence.commit_driver(50).unwrap();
    assert!(fixture.sequence.complete());

    let state = fixture.runtime.state.lock().await;
    let events = serde_json::to_value(state.timers.events()).unwrap();
    assert_eq!(events[2]["kind"], "timer_end");
    assert_eq!(events[2]["before_event"], 50);
    assert!(events[2].get("before_request").is_none());
}

#[tokio::test]
async fn session_cancellation_leaves_the_push_live_and_settles_on_peer_close() {
    let mut fixture = Fixture::awaiting_cancellation().await;
    let wait: ReplayControlRequest = serde_json::from_value(serde_json::json!({
        "command": "session_wait", "sequence": 50
    }))
    .unwrap();
    let state = fixture.runtime.state.clone();
    let response = timeout(
        Duration::from_secs(2),
        session::control(&wait, state.clone()),
    )
    .await
    .unwrap();
    assert_eq!(response["ok"], true);

    let commit: ReplayControlRequest = serde_json::from_value(serde_json::json!({
        "command": "session_commit", "sequence": 50
    }))
    .unwrap();
    let mut driver = tokio::spawn(async move { session::control(&commit, state).await });
    assert!(
        timeout(Duration::from_millis(20), &mut driver)
            .await
            .is_err()
    );
    assert!(!fixture.sequence.complete());
    fixture.client.get_mut().shutdown().await.unwrap();

    let response = timeout(Duration::from_secs(2), driver)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response["ok"], true);
    assert!(fixture.sequence.complete());
    let state = fixture.runtime.state.lock().await;
    let events = serde_json::to_value(state.timers.events()).unwrap();
    assert_eq!(events.as_array().unwrap().len(), 2);
    assert_eq!(events[0]["kind"], "timer_start");
    assert_eq!(events[1]["kind"], "timer_target_cancelled");
    assert_eq!(events[1]["cancel_before_event"], 50);
}

#[tokio::test]
async fn session_without_stop_verifies_each_explicit_exit_cancellation() {
    let mut checkpoints: Vec<_> = ["worker-a", "worker-b", "never-polled"]
        .into_iter()
        .map(|site| {
            serde_json::json!({
                "site": site, "stream": "sse", "occurrence": 1,
                "consumed_through": 0, "cancel_before_event": 50
            })
        })
        .collect();
    checkpoints.push(serde_json::json!({
        "site": "drain", "stream": "sse", "occurrence": 1,
        "consumed_through": 0, "before_event": 50
    }));
    let mut fixture = Fixture::for_session(
        checkpoints,
        &[
            (10, 0, EventKind::SessionSourceStart),
            (40, 0, EventKind::SessionReady),
            (50, 0, EventKind::SessionSourceExit),
        ],
    )
    .await;
    fixture.sequence.commit_driver(10).unwrap();
    let state = fixture.runtime.state.clone();
    let mut receipts = state.lock().await.timers.receipts.subscribe();
    fixture.register("worker-a", 0).await;
    timeout(Duration::from_secs(2), receipts.changed())
        .await
        .unwrap()
        .unwrap();
    let mut first = fixture.replace_client().await;
    fixture.register("worker-b", 0).await;
    timeout(Duration::from_secs(2), receipts.changed())
        .await
        .unwrap()
        .unwrap();
    fixture.sequence.commit_driver(40).unwrap();
    let mut second = fixture.replace_client().await;
    fixture.register("drain", 0).await;
    assert_eq!(fixture.outcome().await, Outcome::Wake);
    write_frame(fixture.client.get_mut(), &Completion::End)
        .await
        .unwrap();
    let wait = serde_json::from_value(serde_json::json!({
        "command": "session_wait", "sequence": 50
    }))
    .unwrap();
    assert_eq!(session::control(&wait, state.clone()).await["ok"], true);

    let commit = serde_json::from_value(serde_json::json!({
        "command": "session_commit", "sequence": 50
    }))
    .unwrap();
    let mut driver = tokio::spawn(async move { session::control(&commit, state).await });
    first.get_mut().shutdown().await.unwrap();
    timeout(Duration::from_secs(2), receipts.changed())
        .await
        .unwrap()
        .unwrap();
    assert!(
        timeout(Duration::from_millis(20), &mut driver)
            .await
            .is_err()
    );
    second.get_mut().shutdown().await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), driver)
            .await
            .unwrap()
            .unwrap()["ok"],
        true
    );
    assert!(fixture.sequence.complete());
}

#[tokio::test]
async fn session_commit_rechecks_a_deadline_registered_while_waiting_for_cancellation() {
    let mut fixture = Fixture::awaiting_cancellation().await;
    let state = fixture.runtime.state.clone();
    let mut receipts = state.lock().await.timers.receipts.subscribe();
    let mut explicit = fixture.replace_client().await;
    let request = serde_json::from_value(serde_json::json!({
        "command": "session_commit", "sequence": 50
    }))
    .unwrap();
    let mut commit = Box::pin(session::control(&request, state));
    tokio::select! {
        biased;
        value = &mut commit => panic!("commit before cancellation: {value}"),
        () = std::future::ready(()) => {}
    }
    fixture.register_delay("new_wait", 0, Some(10)).await;
    assert_eq!(fixture.outcome().await, Outcome::Wake);
    explicit.get_mut().shutdown().await.unwrap();
    timeout(Duration::from_secs(2), receipts.changed())
        .await
        .unwrap()
        .unwrap();
    tokio::select! {
        biased;
        value = &mut commit => panic!("commit before optimistic wait's receipt: {value}"),
        () = std::future::ready(()) => {}
    }
    write_frame(fixture.client.get_mut(), &Completion::End)
        .await
        .unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), commit).await.unwrap()["ok"],
        true
    );
    assert!(fixture.sequence.complete());
}

#[tokio::test]
async fn session_scope_abort_does_not_satisfy_target_cancellation() {
    let mut fixture = Fixture::awaiting_cancellation().await;
    let state = fixture.runtime.state.clone();
    state.lock().await.advance_admission_epoch();
    assert!(matches!(fixture.outcome().await, Outcome::Error { .. }));

    let commit: ReplayControlRequest = serde_json::from_value(serde_json::json!({
        "command": "session_commit", "sequence": 50
    }))
    .unwrap();
    let response = session::control(&commit, state).await;
    assert_eq!(response["ok"], false);
    assert_eq!(
        response["error"],
        "Target timer did not cancel at Source sequence 50"
    );
    assert_eq!(fixture.sequence.progress().last_sequence, Some(40));
}

#[test]
fn before_event_anchor_requires_an_exit_in_the_session_plan() {
    let plan: Plan = serde_json::from_value(serde_json::json!({
        "cases": { (session::TIMER_SCOPE): [{
            "site": "exit", "stream": "sse", "occurrence": 1,
            "consumed_through": 0, "before_event": 20
        }] }
    }))
    .unwrap();
    let source = SequencePlan::compile([SourceEvent {
        sequence: 20,
        dependency_sequence: 0,
        offset_micros: 20,
        kind: EventKind::SessionStop,
    }])
    .unwrap();
    assert!(
        plan.validate_case(session::TIMER_SCOPE, Some(&source))
            .is_err()
    );
    assert!(
        plan.validate_session(session::TIMER_SCOPE, &source)
            .is_err()
    );
}

#[tokio::test]
async fn unplanned_wait_uses_wall_clock_and_wrong_input_position_is_rejected() {
    let mut fixture = Fixture::new().await;
    fixture.register("unplanned", 1).await;
    assert_eq!(fixture.outcome().await, Outcome::WallClock);
    fixture.client = BufReader::new(
        UnixStream::connect(fixture._dir.path().join("timers.sock"))
            .await
            .unwrap(),
    );
    fixture.register("flush", 2).await;
    assert!(matches!(fixture.outcome().await, Outcome::Error { .. }));
    assert!(
        fixture
            .runtime
            .state
            .lock()
            .await
            .timers
            .events()
            .is_empty()
    );
}

#[tokio::test]
async fn advancing_case_epoch_cancels_wait_without_consuming_anchor() {
    let mut fixture = Fixture::new().await;
    fixture.register("flush", 1).await;
    let stream = fixture.sequence.admit(1).unwrap();
    stream
        .wait_delivery(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    stream.publish().unwrap();
    assert_eq!(fixture.outcome().await, Outcome::Wake);

    fixture.runtime.state.lock().await.advance_admission_epoch();
    assert!(matches!(fixture.outcome().await, Outcome::Error { .. }));
    assert!(fixture.sequence.admit(2).is_err());
    assert_eq!(fixture.sequence.expected().unwrap().sequence, 30);
}

#[tokio::test]
async fn socket_only_session_releases_planned_source_time_and_reports_the_real_wake() {
    let mut fixture = Fixture::for_session(
        vec![],
        &[
            (10, 0, EventKind::SessionSourceStart),
            (20, 20, EventKind::Request),
            (30, 20, EventKind::ResponseEnd),
            (50, 0, EventKind::SessionSourceExit),
        ],
    )
    .await;
    fixture.sequence.commit_driver(10).unwrap();
    fixture.register_delay("unplanned", 3, Some(8)).await;
    assert_eq!(fixture.outcome().await, Outcome::Wake);
    assert!(fixture.sequence.event_is_gated(20));
    let mut changed = fixture.sequence.subscribe();
    write_frame(fixture.client.get_mut(), &Completion::End)
        .await
        .unwrap();
    timeout(Duration::from_secs(2), async {
        while fixture.sequence.event_is_gated(20) {
            changed.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    let req = fixture.sequence.admit(20).unwrap();
    req.wait_delivery(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    req.publish().unwrap();
    fixture.sequence.commit_driver(50).unwrap();
    let state = fixture.runtime.state.lock().await;
    let evidence =
        serde_json::to_value(state.session_events.as_ref().unwrap().timer_wakes.all()).unwrap();
    assert_eq!(evidence[0]["registered_seq"], 10);
    assert_eq!(evidence[0]["registered_offset_micros"], 10);
    assert_eq!(evidence[0]["delay_micros"], 8);
    assert_eq!(evidence[0]["deadline_offset_micros"], 18);
    assert_eq!(evidence[0]["wake_seq"], 20);
    assert!(evidence[0].get("stalled_request_micros").is_none());
    assert!(state.timers.events().is_empty());
}

#[tokio::test]
async fn zero_duration_can_wait_at_a_planned_boundary_without_learning_unplanned_wakes() {
    let mut fixture = Fixture::for_session(
        vec![serde_json::json!({
            "site": "planned", "stream": "sse", "occurrence": 1, "consumed_through": 0,
            "before_request": 20
        })],
        &[
            (10, 0, EventKind::SessionSourceStart),
            (20, 20, EventKind::Request),
            (30, 20, EventKind::ResponseEnd),
        ],
    )
    .await;
    fixture.register_delay("unplanned", 0, Some(0)).await;
    assert_eq!(fixture.outcome().await, Outcome::WallClock);
    let _old = fixture.replace_client().await;
    fixture.register_delay("planned", 0, Some(0)).await;
    fixture.sequence.commit_driver(10).unwrap();
    assert_eq!(fixture.outcome().await, Outcome::Wake);
    assert!(fixture.sequence.event_is_gated(20));
    write_frame(fixture.client.get_mut(), &Completion::End)
        .await
        .unwrap();
    assert!(
        fixture
            .runtime
            .state
            .lock()
            .await
            .session_events
            .as_ref()
            .unwrap()
            .timer_wakes
            .near(fixture.sequence.expected().unwrap(), None)
            .is_empty()
    );
}

#[tokio::test]
async fn unrecorded_case_wait_uses_the_source_clock_only_when_reviewed() {
    let mut fixture = Fixture::for_session(
        vec![],
        &[
            (10, 0, EventKind::SessionSourceStart),
            (20, 20, EventKind::Request),
            (30, 20, EventKind::ResponseEnd),
        ],
    )
    .await;
    let plan = fixture._dir.path().join("reviewed-timers.json");
    tokio::fs::write(
        &plan,
        br#"{"reviewed_policy":{"version":1,"sites":{"socketio.acknowledgement":{"case_clock":true}}}}"#,
    )
    .await
    .unwrap();
    fixture.runtime.state.lock().await.timers = Timers::load(&ReplayTimerConfig {
        plan_path: Some(plan),
        socket_path: fixture._dir.path().join("timers.sock"),
    })
    .await
    .unwrap();
    fixture.sequence.commit_driver(10).unwrap();
    let mut request = Registration {
        version: 1,
        case_id: uuid::Uuid::new_v4().to_string(),
        site: "unreviewed".into(),
        stream: "wait".into(),
        occurrence: 1,
        consumed_through: 0,
        delay_micros: Some(5),
    };
    write_frame(fixture.client.get_mut(), &request)
        .await
        .unwrap();
    assert_eq!(fixture.outcome().await, Outcome::WallClock);

    let _old = fixture.replace_client().await;
    request.site = "socketio.acknowledgement".into();
    write_frame(fixture.client.get_mut(), &request)
        .await
        .unwrap();
    assert_eq!(fixture.outcome().await, Outcome::Wake);
    assert!(fixture.sequence.event_is_gated(20));
    write_frame(fixture.client.get_mut(), &Completion::End)
        .await
        .unwrap();
    let mut changed = fixture.sequence.subscribe();
    timeout(Duration::from_secs(1), async {
        while fixture.sequence.event_is_gated(20) {
            changed.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stop_releases_pending_wait_and_new_shutdown_wait_uses_wall_clock() {
    let mut fixture = Fixture::for_session(
        vec![serde_json::json!({
            "site": "shutdown", "stream": "sse", "occurrence": 1, "consumed_through": 0,
            "before_event": 50
        })],
        &[
            (10, 0, EventKind::SessionSourceStart),
            (30, 0, EventKind::SessionStop),
            (50, 0, EventKind::SessionSourceExit),
        ],
    )
    .await;
    fixture.sequence.commit_driver(10).unwrap();
    fixture
        .register_delay("background", 0, Some(u64::MAX))
        .await;
    let commit = serde_json::from_value(serde_json::json!({
        "command":"session_commit","sequence":30
    }))
    .unwrap();
    let state = fixture.runtime.state.clone();
    assert_eq!(session::control(&commit, state).await["ok"], true);
    assert_eq!(fixture.outcome().await, Outcome::WallClock);
    let _old = fixture.replace_client().await;
    fixture.register("shutdown", 0).await;
    assert_eq!(fixture.outcome().await, Outcome::WallClock);
}

#[tokio::test]
async fn pending_long_waits_allow_a_new_short_deadline_and_appear_only_on_nearby_failures() {
    let mut fixture = Fixture::for_session(
        vec![],
        &[
            (10, 0, EventKind::SessionSourceStart),
            (20, 20, EventKind::Request),
            (3_000_030, 20, EventKind::ResponseEnd),
        ],
    )
    .await;
    fixture.sequence.commit_driver(10).unwrap();
    let mut long_waits = Vec::new();
    for _ in 0..65 {
        fixture
            .register_delay("background", 0, Some(u64::MAX))
            .await;
        long_waits.push(fixture.replace_client().await);
    }
    fixture.register_delay("short", 0, Some(20_000)).await;
    assert_eq!(fixture.outcome().await, Outcome::Wake);
    write_frame(fixture.client.get_mut(), &Completion::End)
        .await
        .unwrap();
    timeout(
        Duration::from_secs(2),
        tokio::io::AsyncBufReadExt::fill_buf(&mut fixture.client),
    )
    .await
    .unwrap()
    .unwrap();
    let mut state = fixture.runtime.state.lock().await;
    let session = state.session_events.as_mut().unwrap();
    let mut expected = fixture.sequence.expected().unwrap();
    assert!(session.timer_wakes.near(expected, Some(10)).is_empty());
    expected.offset_micros += 2_000_001;
    assert!(session.timer_wakes.near(expected, None).is_empty());
    session.fail(None, None, "missing request");
    let report = serde_json::to_value(session.report()).unwrap();
    assert_eq!(
        report["failure"]["optimistic_timer_wakes"][0]["site"],
        "short"
    );
    assert!(
        report["failure"]["optimistic_timer_wakes"][0]["stalled_request_micros"]
            .as_u64()
            .unwrap()
            >= 9_990
    );
    drop(long_waits);
}

mod inferred;
