//! Control polling order and elapsed time independently of the socket scheduler.
use super::*;
use crate::replay::admission::request::{DependencyRequestAdapter, execute};
use tokio::time::Instant;
use traffic_engine_replay::replay::native::request::{Request, RequestAdmission};
use traffic_protocol::connection::RecordedInput;
use traffic_protocol_redis::message::RequestMessage;

async fn publishes() -> Result<(Fixture, Request, Request)> {
    publishes_with_gap(0, None).await
}

async fn recorded_request(fixture: &Fixture, index: usize) -> Request {
    let state = fixture.runtime.state.lock().await;
    let exchange = &state.native.core.exchanges[index];
    let RecordedInput::Request(message) = &exchange.native.input else {
        unreachable!()
    };
    Request {
        protocol: exchange.protocol,
        endpoint: exchange.native.endpoint.clone(),
        message: message.clone(),
        projection: None,
        evidence: None,
        session: None,
        lane: None,
        request_session: None,
        session_owner: None,
        admission: RequestAdmission::Required,
        observed: chrono::Utc::now(),
        pending_bytes: 20,
        diagnostics: Default::default(),
        fifo: None,
    }
}

async fn publishes_with_gap(
    gap_micros: u64,
    other_endpoint: Option<&str>,
) -> Result<(Fixture, Request, Request)> {
    let fixture = Fixture::load(true).await?;
    let mut later = exchange(
        Uuid::new_v4(),
        "PUBLISH",
        &["items", r#"{"item":"b"}"#],
        b":2\r\n",
        "integer",
    );
    if let Some(host) = other_endpoint {
        later.0["target_host"] = json!(host);
    }
    fixture
        .install_schedule(
            vec![
                exchange(
                    Uuid::new_v4(),
                    "PUBLISH",
                    &["items", r#"{"item":"a"}"#],
                    b":1\r\n",
                    "integer",
                ),
                later,
            ],
            |mut events| {
                for event in &mut events[3..] {
                    event.source.offset_micros += gap_micros;
                }
                events
            },
        )
        .await?;
    let a = recorded_request(&fixture, 1).await;
    let mut b = recorded_request(&fixture, 4).await;
    b.endpoint = a.endpoint.clone();
    Ok((fixture, a, b))
}

#[tokio::test(start_paused = true)]
async fn a_later_publish_cannot_delay_the_head_past_its_first_unmatched_command() -> Result<()> {
    for same_lane in [true, false] {
        let fixture = Fixture::load(true).await?;
        let head_lane = Uuid::new_v4();
        let lane = if same_lane { head_lane } else { Uuid::new_v4() };
        let mut records = vec![exchange(
            head_lane,
            "PUBLISH",
            &["items", r#"{"item":"a"}"#],
            b":1\r\n",
            "integer",
        )];
        if !same_lane {
            records.push(exchange(lane, "GET", &["lock"], FIRST, "bulk_string"));
        }
        let mut later = exchange(
            lane,
            "PUBLISH",
            &["items", r#"{"item":"b"}"#],
            b":2\r\n",
            "integer",
        );
        later.0["sequence"] = json!(2);
        later.1 = ProtocolRef::connection("redis", lane, 2);
        let later_seq = records.len() * 3 + 1;
        records.push(later);
        fixture.install(records).await?;

        let mut arrived = recorded_request(&fixture, later_seq).await;
        let start = Instant::now();
        let matched = execute(
            &fixture.runtime.state,
            &mut arrived,
            start + Duration::from_secs(2),
        )
        .await?;
        assert_eq!(matched.index, 1);
        assert_eq!(Instant::now(), start);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn early_reads_and_fifo_claims_wait_for_a_different_command_on_the_source_socket()
-> Result<()> {
    for fifo in [false, true] {
        let fixture = Fixture::new().await?;
        let lane = Uuid::new_v4();
        let mut later = exchange(lane, "GET", &["third"], SECOND, "bulk_string");
        later.0["sequence"] = json!(2);
        later.1 = ProtocolRef::connection("redis", lane, 2);
        fixture
            .install(vec![
                exchange(
                    Uuid::new_v4(),
                    "HSCAN",
                    &["first", "0"],
                    EMPTY_SCAN,
                    "array",
                ),
                exchange(lane, "HSCAN", &["second", "0"], EMPTY_SCAN, "array"),
                later,
            ])
            .await?;
        let mut arrived = recorded_request(&fixture, 7).await;
        let mut head = recorded_request(&fixture, 1).await;
        if fifo {
            let wire = traffic_replay::fifo::FifoConnection::new(fixture.timeline.clone());
            arrived.fifo = Some(wire.request());
            head.fifo = Some(wire.request());
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut early = Box::pin(execute(&fixture.runtime.state, &mut arrived, deadline));
        assert!(futures_util::poll!(&mut early).is_pending());
        assert_eq!(fixture.timeline.expected().unwrap().sequence, 1);
        if fifo {
            let admission = execute(&fixture.runtime.state, &mut head, deadline).await?;
            assert_eq!(admission.index, 1);
            assert!(futures_util::poll!(&mut early).is_pending());
            assert_eq!(fixture.timeline.expected().unwrap().sequence, 2);
        }
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_decoded_fifo_peer_delays_a_mapping_only_while_a_better_request_is_live() -> Result<()> {
    for better in [false, true] {
        let (fixture, head, mut arrived) =
            publishes_with_gap(30_000, Some("other-cache.internal")).await?;
        let wire = traffic_replay::fifo::FifoConnection::new(fixture.timeline.clone());
        arrived.fifo = Some(wire.decoded_request(arrived.message.clone(), arrived.observed.into()));
        let message = if better {
            &head.message
        } else {
            &arrived.message
        };
        let peer = wire.decoded_request(message.clone(), head.observed.into());
        let start = Instant::now();
        let mut pending = Box::pin(execute(
            &fixture.runtime.state,
            &mut arrived,
            start + Duration::from_secs(2),
        ));
        if better {
            assert!(futures_util::poll!(&mut pending).is_pending());
            drop(peer);
        }
        assert_eq!(pending.await?.index, 1);
        assert_eq!(Instant::now(), start);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn already_parked_exact_request_wins_without_a_later_source_candidate() -> Result<()> {
    let (fixture, mut a, mut b) = publishes_with_gap(30_000, Some("other-cache.internal")).await?;
    let state = &fixture.runtime.state;
    let start = Instant::now();
    let mut parked = {
        let mut state = state.lock().await;
        let mut observation = a.observe_once(&mut state);
        a.observe_pending(&state, &mut observation);
        observation
    };
    let mut competing = Box::pin(execute(state, &mut b, start + Duration::from_secs(2)));
    assert!(futures_util::poll!(&mut competing).is_pending());
    drop(parked.pending.take());
    assert_eq!(competing.await?.index, 1);
    assert_eq!(Instant::now(), start);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_exact_read_reserves_its_slot_before_the_frontier_and_releases_it_on_cancel()
-> Result<()> {
    for cancel in [false, true] {
        let fixture = Fixture::new().await?;
        let read_lane = Uuid::new_v4();
        let mut later = exchange(read_lane, "GET", &["key"], SECOND, "bulk_string");
        later.0["sequence"] = json!(2);
        later.1 = ProtocolRef::connection("redis", read_lane, 2);
        fixture
            .install(vec![
                exchange(
                    Uuid::new_v4(),
                    "SET",
                    &["key", "a"],
                    b"+OK\r\n",
                    "simple_string",
                ),
                exchange(read_lane, "GET", &["key"], FIRST, "bulk_string"),
                exchange(
                    Uuid::new_v4(),
                    "PUBLISH",
                    &["events", "a"],
                    b":1\r\n",
                    "integer",
                ),
                later,
            ])
            .await?;
        let mut first = recorded_request(&fixture, 4).await;
        let mut second = recorded_request(&fixture, 10).await;
        let state = &fixture.runtime.state;
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut parked = Box::pin(execute(state, &mut first, deadline));
        assert!(futures_util::poll!(&mut parked).is_pending());
        {
            let state = state.lock().await;
            let pending = &state.session_events.as_ref().unwrap().pending_requests;
            assert!(pending.read_slot_reserved_for_peer(4, None, state.admission_epoch));
            assert!(!pending.read_slot_reserved_for_peer(10, None, state.admission_epoch));
        }
        assert_eq!(fixture.timeline.expected().unwrap().sequence, 1);

        let (mut wire, _server) = fixture.connect().await?;
        wire.write_all(&traffic_protocol_redis::encode_array(&[
            b"SET", b"key", b"a",
        ]))
        .await?;
        receive(&mut wire, b"+OK\r\n").await?;
        if let Some(waiter) = fixture.timeline.wait_for_frontier(4) {
            waiter.changed().await;
        }
        assert_eq!(fixture.timeline.expected().unwrap().sequence, 4);

        let mut newcomer = Box::pin(execute(state, &mut second, deadline));
        // Poll the new arrival before giving the parked request a chance to retry.
        assert!(futures_util::poll!(&mut newcomer).is_pending());
        assert_eq!(fixture.timeline.expected().unwrap().sequence, 4);
        if cancel {
            drop(parked);
            assert_eq!(newcomer.await?.index, 4);
        } else {
            assert_eq!(parked.await?.index, 4);
        }
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_pending_read_matches_the_first_copy_after_its_lane_opens() -> Result<()> {
    let fixture = Fixture::new().await?;
    let lane = Uuid::new_v4();
    let mut first_read = exchange(lane, "GET", &["lease"], FIRST, "bulk_string");
    first_read.0["sequence"] = json!(2);
    first_read.1 = ProtocolRef::connection("redis", lane, 2);
    fixture
        .install(vec![
            exchange(lane, "DEL", &["other-lease"], b":1\r\n", "integer"),
            first_read,
            exchange(Uuid::new_v4(), "GET", &["lease"], SECOND, "bulk_string"),
        ])
        .await?;

    let mut request = recorded_request(&fixture, 4).await;
    let state = &fixture.runtime.state;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut pending = Box::pin(execute(state, &mut request, deadline));
    assert!(futures_util::poll!(&mut pending).is_pending());

    let (mut wire, _server) = fixture.connect().await?;
    wire.write_all(&traffic_protocol_redis::encode_array(&[
        b"DEL",
        b"other-lease",
    ]))
    .await?;
    receive(&mut wire, b":1\r\n").await?;
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(25), &mut pending)
            .await??
            .index,
        4
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn exact_bytes_from_an_ineligible_transaction_cannot_hold_a_slot() -> Result<()> {
    let (fixture, mut a, mut b) = publishes_with_gap(30_000, Some("other-cache.internal")).await?;
    a.request_session = Some(traffic_protocol::connection::RequestSession {
        implicit_start_pending: true,
        ..Default::default()
    });
    let state = &fixture.runtime.state;
    let start = Instant::now();
    let _parked = {
        let mut state = state.lock().await;
        let mut observation = a.observe_once(&mut state);
        a.observe_pending(&state, &mut observation);
        observation
    };
    assert_eq!(
        execute(state, &mut b, start + Duration::from_secs(2))
            .await?
            .index,
        1
    );
    assert_eq!(Instant::now(), start);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_verified_later_match_waits_for_the_head_past_fifty_milliseconds() -> Result<()> {
    let (fixture, mut a, mut b) = publishes_with_gap(40_000, None).await?;
    let start = Instant::now();
    let limit = start + Duration::from_secs(2);
    let state = &fixture.runtime.state;
    let mut early = Box::pin(execute(state, &mut b, limit));
    assert!(futures_util::poll!(&mut early).is_pending());
    let arrival_delay = Duration::from_millis(75);
    tokio::time::advance(arrival_delay).await;
    assert!(futures_util::poll!(&mut early).is_pending());
    let matched = execute(state, &mut a, limit).await?;
    assert_eq!(matched.index, 1);
    assert_eq!(Instant::now() - start, arrival_delay);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_later_rpc_with_a_fresh_request_id_waits_for_the_closer_source_slot() -> Result<()> {
    let fixture = Fixture::load(true).await?;
    let source_host = Uuid::new_v4().simple().to_string();
    let target_host = Uuid::new_v4().simple().to_string();
    let payload = |host: &str, task: &str, callback: u64| {
        json!({
            "method": "emit", "event": "runtime:rpc", "host_id": host,
            "binary": false, "namespace": "/local-executor", "room": "device",
            "skip_sid": null, "callback": ["device", "/local-executor", callback],
            "data": [{
                "method": "tasks.read",
                "request_id": Uuid::new_v4().simple().to_string(),
                "payload": {"taskId": task, "workspacePath": format!("/work/{task}")}
            }]
        })
        .to_string()
    };
    fixture
        .install_schedule(
            vec![
                exchange(
                    Uuid::new_v4(),
                    "PUBLISH",
                    &["events", &payload(&source_host, "a", 1)],
                    b":1\r\n",
                    "integer",
                ),
                exchange(
                    Uuid::new_v4(),
                    "PUBLISH",
                    &["events", &payload(&source_host, "b", 2)],
                    b":2\r\n",
                    "integer",
                ),
            ],
            |mut events| {
                for event in &mut events[3..] {
                    event.source.offset_micros += 10_000;
                }
                events
            },
        )
        .await?;
    let mut head = recorded_request(&fixture, 1).await;
    let mut later = recorded_request(&fixture, 4).await;
    let message = |task, callback| {
        std::sync::Arc::new(RequestMessage {
            observation: None,
            command: "PUBLISH".into(),
            args: vec![
                "events".into(),
                payload(&target_host, task, callback).into(),
            ],
            resp_version: 2,
            database: 0,
            username: None,
        })
    };
    head.message = message("a", 2);
    later.message = message("b", 1);
    let deadline = Instant::now() + Duration::from_secs(2);
    let state = &fixture.runtime.state;
    let mut parked = Box::pin(execute(state, &mut later, deadline));
    assert!(futures_util::poll!(&mut parked).is_pending());
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 1);
    assert_eq!(execute(state, &mut head, deadline).await?.index, 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn concurrent_lease_writes_keep_exact_keys_with_fresh_tokens() -> Result<()> {
    let fixture = Fixture::load(true).await?;
    let lease = |key, token| {
        exchange(
            Uuid::new_v4(),
            "SET",
            &[key, token, "NX", "PX", "30000"],
            b"+OK\r\n",
            "simple_string",
        )
    };
    fixture
        .install(vec![
            lease("lease:first", "00000000000000000000000000000001"),
            lease("lease:second", "00000000000000000000000000000002"),
        ])
        .await?;
    let write = |key: &str, token: &str| {
        std::sync::Arc::new(RequestMessage {
            observation: None,
            command: "SET".into(),
            args: [key, token, "NX", "PX", "30000"]
                .into_iter()
                .map(|argument| argument.as_bytes().to_vec().into())
                .collect(),
            resp_version: 2,
            database: 0,
            username: None,
        })
    };
    let mut head = recorded_request(&fixture, 1).await;
    let mut later = recorded_request(&fixture, 4).await;
    head.message = write("lease:first", "88888888888888888888888888888881");
    later.message = write("lease:second", "88888888888888888888888888888882");
    let deadline = Instant::now() + Duration::from_secs(2);
    let state = &fixture.runtime.state;
    let mut early = Box::pin(execute(state, &mut later, deadline));
    assert!(futures_util::poll!(&mut early).is_pending());
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 1);
    assert_eq!(execute(state, &mut head, deadline).await?.index, 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn expiry_rechecks_parked_peers_and_cancellation_releases_the_original_match() -> Result<()> {
    let (fixture, mut a, mut b) = publishes().await?;
    let state = &fixture.runtime.state;
    let start = Instant::now();
    let mut observed = {
        let mut state = state.lock().await;
        let mut observed = a.observe_once(&mut state);
        a.observe_pending(&state, &mut observed);
        observed
    };
    let mut early = Box::pin(execute(state, &mut b, start + Duration::from_secs(2)));
    assert!(futures_util::poll!(&mut early).is_pending());
    for advance_ms in [1, 98, 1] {
        tokio::time::advance(Duration::from_millis(advance_ms)).await;
        fixture.timeline.wake_requests();
        assert!(futures_util::poll!(&mut early).is_pending());
    }
    drop(observed.pending.take());
    let matched = early.await?;
    assert_eq!(matched.index, 1);
    assert_eq!(Instant::now() - start, Duration::from_millis(100));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_lone_candidate_retries_once_at_the_shared_deadline() -> Result<()> {
    let (fixture, _, mut b) = publishes().await?;
    let start = Instant::now();
    let matched = execute(
        &fixture.runtime.state,
        &mut b,
        start + Duration::from_secs(2),
    )
    .await?;
    assert_eq!(matched.index, 1);
    assert_eq!(Instant::now() - start, Duration::from_millis(100));
    Ok(())
}
