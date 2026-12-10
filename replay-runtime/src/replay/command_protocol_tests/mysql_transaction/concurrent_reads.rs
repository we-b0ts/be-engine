//! Two Target SQL connections reach an identical read in reversed order.
use super::super::redis_early_reads::Fixture as StreamingFixture;
use super::*;
use anyhow::Result;
use traffic_model::recording::ProtocolRef;
use traffic_protocol::{ProtocolId, connection::Endpoint};
use traffic_replay::{EventKind, SequenceRuntime, SourceEvent, StreamEvent};

#[path = "request_arbitration.rs"]
mod request_arbitration;

const SHARED: &str = "SELECT id FROM grants WHERE group_id = 18";
const B: &str = "SELECT name FROM installations WHERE owner = 1";
const C: &str = "SELECT version FROM releases WHERE id = 17";

fn read(lane: Uuid, ordinal: u64, sql: &str, column: &str) -> (Value, ProtocolRef, EventKind) {
    (
        json!({
            "event_type":"mysql_exchange", "capture_complete":true, "outcome":"response",
            "connection_id":lane, "query_sequence":ordinal, "target_host":"mysql.test", "target_port":3306,
            "database":"app", "username":"reader", "command":"COM_QUERY", "sql":sql, "server_status_before":2,
            "response":{
                "status":"resultset", "server_status":2,
                "columns":[{"name":column,"family":"integer","sql_type":"INT","column_type_code":3}],
                "rows":[], "row_count":0,
            }
        }),
        ProtocolRef::connection("mysql", lane, ordinal),
        EventKind::Request,
    )
}

async fn source(second_column: &str) -> Result<StreamingFixture> {
    let fixture = StreamingFixture::new().await?;
    let left = Uuid::new_v4();
    let right = Uuid::new_v4();
    fixture
        .install_session_schedule(
            vec![
                read(left, 1, SHARED, "id"),
                read(left, 2, B, "name"),
                read(right, 1, SHARED, second_column),
                read(right, 2, C, "version"),
            ],
            None,
            |mut events| {
                // Source admits B at 6, SHARED on the other lane at 11 and C at
                // 16. B's End starts at 9 and completes after both other reads.
                let mut end = events.remove(9);
                assert_eq!(end.source.kind, EventKind::ResponseEnd);
                assert_eq!(end.source.dependency_sequence, 6);
                end.source.sequence = 21;
                end.source.offset_micros = 21;
                events.push(end);
                events
            },
        )
        .await?;
    Ok(fixture)
}

async fn receive_result(socket: &mut TcpStream, expected_column: &str) {
    receive_result_in_mode(socket, expected_column, 2).await;
}

async fn receive_result_in_mode(socket: &mut TcpStream, expected_column: &str, status: u16) {
    receive_result_headers(socket, expected_column, status).await;
    receive_result_eof(socket, 4, status).await;
}

async fn receive_result_headers(socket: &mut TcpStream, expected_column: &str, status: u16) {
    assert_eq!(packet(socket).await.unwrap().payload, [1]);
    let meta = packet(socket).await.unwrap().payload;
    let column = traffic_protocol_mysql::semantic::parse_column_definition(&meta).unwrap();
    assert_eq!(column.name, expected_column);
    receive_result_eof(socket, 3, status).await;
}

async fn receive_result_eof(socket: &mut TcpStream, expected_packet: u8, status: u16) {
    let eof = packet(socket).await.unwrap();
    assert_eq!(eof.sequence_id, expected_packet);
    assert_eq!(eof.payload[0], 0xfe);
    assert_eq!(
        u16::from_le_bytes(eof.payload[3..5].try_into().unwrap()),
        status
    );
}

#[tokio::test]
async fn stalled_mysql_read_can_open_its_transaction_before_the_duplicate_arrives() -> Result<()> {
    for second_column in ["id", "other_id"] {
        let fixture = StreamingFixture::new().await?;
        let mut first = read(Uuid::new_v4(), 1, SHARED, "id");
        let mut second = read(Uuid::new_v4(), 1, SHARED, second_column);
        for record in [&mut first.0, &mut second.0] {
            record["server_status_before"] = json!(0);
            record["response"]["server_status"] = json!(1);
        }
        fixture
            .install_session_schedule(
                vec![first, second],
                Some(traffic_protocol::connection::ReplaySessionStep::ImplicitStart),
                |mut events| {
                    // Both Source reads arrived before the first header was written.
                    let order = [1, 7, 8, 9, 10, 6, 11, 12, 13, 14];
                    for (event, sequence) in events.iter_mut().zip(order) {
                        event.source.sequence = sequence;
                        event.source.offset_micros = sequence;
                        event.receipt_start =
                            event.receipt_start.map(|start| order[start as usize - 1]);
                    }
                    events.sort_by_key(|event| event.source.sequence);
                    events
                },
            )
            .await?;

        let (mut first, first_task) = connect_mysql(&fixture.runtime).await;
        let (mut second, second_task) = connect_mysql(&fixture.runtime).await;
        assert_eq!(ok_status(&mut first, "SET autocommit=0").await & 3, 0);
        assert_eq!(ok_status(&mut second, "SET autocommit=0").await & 3, 0);
        send_query(&mut first, SHARED).await;
        if let Some(wait) = fixture.timeline.wait_for_frontier(6) {
            tokio::time::timeout(Duration::from_secs(1), wait.changed()).await?;
        }
        tokio::time::timeout(
            Duration::from_secs(1),
            receive_result_in_mode(&mut first, "id", 1),
        )
        .await?;
        assert_eq!(fixture.timeline.expected().unwrap().sequence, 6);
        send_query(&mut second, SHARED).await;
        receive_result_in_mode(&mut second, second_column, 1).await;
        if let Some(wait) = fixture.timeline.wait_for_frontier(u64::MAX) {
            tokio::time::timeout(Duration::from_secs(1), wait.changed()).await?;
        }
        assert!(fixture.timeline.complete());
        assert_eq!(
            fixture.runtime.state.lock().await.native.snapshot()["mysql"].matched_count,
            2
        );
        drop((first, second));
        first_task.await??;
        second_task.await??;
    }
    Ok(())
}

#[tokio::test]
async fn stalled_workspace_read_unblocks_duplicate_mysql_reads_on_other_lanes() -> Result<()> {
    const JSON_LOOKUP: &str = "SELECT id FROM loop_items WHERE CAST(CASE JSON_EXTRACT(metadata, '$.item') WHEN 'null' THEN NULL ELSE JSON_UNQUOTE(JSON_EXTRACT(metadata, '$.item')) END AS SIGNED INTEGER) = 18";
    for column in ["id", "different_id"] {
        let fixture = StreamingFixture::new().await?;
        let first_lane = Uuid::new_v4();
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
        fixture
            .install_session_schedule(
                vec![
                    read(first_lane, 1, SHARED, "id"),
                    http,
                    read(first_lane, 2, B, "name"),
                    read(Uuid::new_v4(), 1, JSON_LOOKUP, "item_id"),
                    read(Uuid::new_v4(), 1, SHARED, column),
                    read(Uuid::new_v4(), 1, SHARED, column),
                ],
                None,
                |mut events| {
                    // HTTP is admitted before B. Its output is interleaved
                    // between B and the first duplicate's reply.
                    let order = [
                        1, 2, 3, 4, 5, 6, 20, 21, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 22,
                        23, 25, 26, 24, 27, 28, 29, 30,
                    ];
                    for (event, sequence) in events.iter_mut().zip(order) {
                        event.source.sequence = sequence;
                        event.source.offset_micros =
                            sequence + if sequence >= 19 { 13_000 } else { 0 };
                        event.receipt_start =
                            event.receipt_start.map(|start| order[start as usize - 1]);
                    }
                    events.sort_by_key(|event| event.source.sequence);
                    events
                },
            )
            .await?;
        let (mut first, first_task) = connect_mysql(&fixture.runtime).await;
        let (mut second, second_task) = connect_mysql(&fixture.runtime).await;
        let (mut third, third_task) = connect_mysql(&fixture.runtime).await;

        send_query(&mut first, SHARED).await;
        receive_result(&mut first, "id").await;
        let http = fixture.timeline.admit(6)?;
        send_query(&mut second, SHARED).await;
        send_query(&mut third, SHARED).await;
        // B only comes after the queries on the other wires get replies.
        tokio::time::timeout(Duration::from_secs(1), async {
            receive_result(&mut second, column).await;
            receive_result(&mut third, column).await;
        })
        .await?;
        assert_eq!(fixture.timeline.expected().unwrap().sequence, 9);
        assert!(!http.complete());
        send_query(&mut first, B).await;
        receive_result(&mut first, "name").await;
        send_query(&mut first, JSON_LOOKUP).await;
        receive_result(&mut first, "item_id").await;
        http.wait_delivery(tokio::time::Instant::now() + Duration::from_secs(1))
            .await?;
        http.publish()?;
        finish(&fixture, 5).await?;
        drop((first, second, third));
        first_task.await??;
        second_task.await??;
        third_task.await??;
    }
    Ok(())
}

async fn wait_parked(fixture: &StreamingFixture) -> Result<()> {
    let endpoint = Endpoint {
        host: "mysql.test".into(),
        port: 3306,
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if fixture
                .runtime
                .state
                .lock()
                .await
                .session_events
                .as_ref()
                .unwrap()
                .pending_requests
                .first_for(ProtocolId::new("mysql"), &endpoint)
                .is_some()
            {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 6);
    Ok(())
}

async fn finish(fixture: &StreamingFixture, expected_matches: usize) -> Result<()> {
    if let Some(wait) = fixture.timeline.wait_for_frontier(u64::MAX) {
        tokio::time::timeout(Duration::from_secs(1), wait.changed()).await?;
    }
    assert!(fixture.timeline.complete());
    let state = fixture.runtime.state.lock().await;
    assert_eq!(
        state.native.snapshot()["mysql"].matched_count,
        expected_matches
    );
    Ok(())
}

async fn admitted_reads(second_column: &str) -> Result<StreamingFixture> {
    let fixture = StreamingFixture::new().await?;
    let left = Uuid::new_v4();
    let right = Uuid::new_v4();
    fixture
        .install_session_schedule(
            vec![
                read(left, 1, SHARED, "id"),
                read(right, 1, SHARED, second_column),
                read(left, 2, B, "name"),
                read(right, 2, C, "version"),
            ],
            None,
            |mut events| {
                // Keep the request sequences at 1, 6, 11, and 16. The first
                // grant ends after the second grant arrives. Request 11 then
                // blocks all output of the second grant.
                let order = [
                    1, 2, 3, 7, 8, 6, 12, 13, 14, 15, 11, 21, 22, 23, 24, 16, 17, 18, 19, 20,
                ];
                for (event, sequence) in events.iter_mut().zip(order) {
                    event.source.sequence = sequence;
                    event.source.offset_micros = sequence;
                    event.receipt_start =
                        event.receipt_start.map(|start| order[start as usize - 1]);
                }
                events.sort_by_key(|event| event.source.sequence);
                events
            },
        )
        .await?;
    Ok(fixture)
}

async fn prepare_grant(client: &mut TcpStream) -> Result<u32> {
    write_packet(
        client,
        &MysqlPacket {
            sequence_id: 0,
            payload: b"\x16SELECT id FROM grants WHERE group_id = ?".to_vec(),
        },
    )
    .await?;
    let prepared = packet(client).await.unwrap().payload;
    assert_eq!(prepared[0], 0);
    assert_eq!(&prepared[5..9], &[1, 0, 1, 0]);
    for _ in 0..2 {
        let _definition = packet(client).await.unwrap();
        assert_eq!(packet(client).await.unwrap().payload[0], 0xfe);
    }
    Ok(u32::from_le_bytes(prepared[1..5].try_into()?))
}

async fn execute_grant(client: &mut TcpStream, statement: u32) -> Result<()> {
    let mut payload = vec![0x17];
    payload.extend_from_slice(&statement.to_le_bytes());
    payload.extend_from_slice(&[0, 1, 0, 0, 0, 0, 1, 8, 0]);
    payload.extend_from_slice(&18_i64.to_le_bytes());
    write_packet(
        client,
        &MysqlPacket {
            sequence_id: 0,
            payload,
        },
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn admitted_equivalent_mysql_grant_replies_before_the_blocked_successor() -> Result<()> {
    for reversed in [true, false] {
        let fixture = admitted_reads("id").await?;
        let (mut left, left_task) = connect_mysql(&fixture.runtime).await;
        let (mut right, right_task) = connect_mysql(&fixture.runtime).await;
        let (first, second) = if reversed {
            (&mut right, &mut left)
        } else {
            (&mut left, &mut right)
        };
        let statement = prepare_grant(second).await?;
        send_query(first, SHARED).await;
        if let Some(wait) = fixture.timeline.wait_for_frontier(6) {
            tokio::time::timeout(Duration::from_secs(1), wait.changed()).await?;
        }
        assert_eq!(fixture.timeline.expected().unwrap().sequence, 6);
        execute_grant(second, statement).await?;
        receive_result(first, "id").await;
        receive_result(second, "id").await;
        assert_eq!(fixture.timeline.expected().unwrap().sequence, 11);

        send_query(&mut left, B).await;
        send_query(&mut right, C).await;
        receive_result(&mut left, "name").await;
        receive_result(&mut right, "version").await;
        finish(&fixture, 4).await?;
        drop((left, right));
        left_task.await??;
        right_task.await??;
    }
    Ok(())
}

#[tokio::test]
async fn stalled_mysql_read_finishes_partial_result_before_the_blocked_request() -> Result<()> {
    let fixture = StreamingFixture::new().await?;
    let left = Uuid::new_v4();
    let right = Uuid::new_v4();
    let mut first = read(left, 1, SHARED, "id");
    let mut second = read(right, 1, SHARED, "id");
    for record in [&mut first.0, &mut second.0] {
        record["response"]["row_count"] = json!(4);
        record["response"]["rows"] =
            json!([1, 2, 3, 4].map(|value| [json!({"kind":"integer", "value":value})]));
    }
    fixture
        .install_session_schedule(
            vec![first, second, read(left, 2, B, "name")],
            None,
            |mut events| {
                // B is observed after the second row starts, before its receipt.
                let order = |sequence| match sequence {
                    20..=26 => sequence + 8,
                    28.. => sequence + 7,
                    _ => sequence,
                };
                for event in &mut events {
                    event.source.sequence = order(event.source.sequence);
                    event.source.offset_micros = event.source.sequence;
                    event.receipt_start = event.receipt_start.map(order);
                }
                events.sort_by_key(|event| event.source.sequence);
                events
            },
        )
        .await?;

    let (mut first, first_task) = connect_mysql(&fixture.runtime).await;
    let (mut second, second_task) = connect_mysql(&fixture.runtime).await;
    send_query(&mut first, SHARED).await;
    receive_result_headers(&mut first, "id", 2).await;
    for value in b'1'..=b'4' {
        assert_eq!(packet(&mut first).await.unwrap().payload, [1, value]);
    }
    receive_result_eof(&mut first, 8, 2).await;

    let gate = fixture.timeline.hold_learned_timer(34).unwrap();
    send_query(&mut second, SHARED).await;
    receive_result_headers(&mut second, "id", 2).await;
    for value in b'1'..=b'2' {
        assert_eq!(packet(&mut second).await.unwrap().payload, [1, value]);
    }
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 27);
    assert!(
        tokio::time::timeout(Duration::from_millis(25), second.peek(&mut [0]))
            .await
            .is_err()
    );
    drop(gate);

    tokio::time::timeout(Duration::from_secs(1), async {
        for value in b'3'..=b'4' {
            assert_eq!(packet(&mut second).await.unwrap().payload, [1, value]);
        }
        receive_result_eof(&mut second, 8, 2).await;
    })
    .await?;
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 27);

    send_query(&mut second, B).await;
    receive_result(&mut second, "name").await;
    finish(&fixture, 3).await?;
    drop((first, second));
    first_task.await??;
    second_task.await??;
    Ok(())
}

#[tokio::test]
async fn equivalent_admitted_mysql_read_can_reply_across_a_redis_unlock() -> Result<()> {
    let fixture = StreamingFixture::new().await?;
    let first_lane = Uuid::new_v4();
    let unlock = [
        "EVALSHA",
        "c3f8721cbb97f72bc19e972846bd7aaf91901658",
        "1",
        "lease:example",
        "token",
    ];
    fixture
        .install_session_schedule(
            vec![
                read(first_lane, 1, SHARED, "id"),
                read(Uuid::new_v4(), 1, SHARED, "id"),
                read(first_lane, 2, B, "name"),
                super::super::redis_early_reads::exchange(
                    Uuid::new_v4(),
                    unlock[0],
                    &unlock[1..],
                    b":1\r\n",
                    "integer",
                ),
            ],
            None,
            |mut events| {
                // Source admits both successor requests before returning the
                // second grant. The grant has to reply before Target can send B.
                let order = [
                    1, 2, 3, 4, 5, 6, 17, 18, 19, 20, 11, 21, 22, 23, 24, 16, 25, 26,
                ];
                for (event, sequence) in events.iter_mut().zip(order) {
                    event.source.sequence = sequence;
                    event.source.offset_micros = sequence;
                    event.receipt_start =
                        event.receipt_start.map(|start| order[start as usize - 1]);
                }
                events.sort_by_key(|event| event.source.sequence);
                events
            },
        )
        .await?;
    let (mut first, first_task) = connect_mysql(&fixture.runtime).await;
    let (mut second, second_task) = connect_mysql(&fixture.runtime).await;
    let (mut redis, redis_task) = fixture.connect().await?;
    send_query(&mut first, SHARED).await;
    receive_result(&mut first, "id").await;
    send_query(&mut second, SHARED).await;
    receive_result(&mut second, "id").await;
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 11);

    send_query(&mut second, B).await;
    let unlock_bytes: Vec<_> = unlock.iter().map(|value| value.as_bytes()).collect();
    redis
        .write_all(&traffic_protocol_redis::encode_array(&unlock_bytes))
        .await?;
    receive_result(&mut second, "name").await;
    let mut result = [0; 4];
    tokio::time::timeout(Duration::from_secs(1), redis.read_exact(&mut result)).await??;
    assert_eq!(&result, b":1\r\n");
    if let Some(wait) = fixture.timeline.wait_for_frontier(u64::MAX) {
        tokio::time::timeout(Duration::from_secs(1), wait.changed()).await?;
    }
    assert!(fixture.timeline.complete());
    drop((first, second, redis));
    first_task.await??;
    second_task.await??;
    redis_task.await??;
    Ok(())
}

#[tokio::test]
async fn admitted_duplicate_mysql_reads_keep_their_own_recorded_replies() -> Result<()> {
    let fixture = admitted_reads("different_id").await?;
    let (mut left, left_task) = connect_mysql(&fixture.runtime).await;
    let (mut right, right_task) = connect_mysql(&fixture.runtime).await;
    send_query(&mut left, SHARED).await;
    if let Some(wait) = fixture.timeline.wait_for_frontier(6) {
        tokio::time::timeout(Duration::from_secs(1), wait.changed()).await?;
    }
    send_query(&mut right, SHARED).await;
    receive_result(&mut left, "id").await;
    if let Some(wait) = fixture.timeline.wait_for_frontier(11) {
        tokio::time::timeout(Duration::from_secs(1), wait.changed()).await?;
    }
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 11);
    tokio::time::timeout(
        Duration::from_secs(1),
        receive_result(&mut right, "different_id"),
    )
    .await?;
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 11);

    send_query(&mut left, B).await;
    send_query(&mut right, C).await;
    receive_result(&mut left, "name").await;
    receive_result(&mut right, "version").await;
    finish(&fixture, 4).await?;
    drop((left, right));
    left_task.await??;
    right_task.await??;
    Ok(())
}

#[tokio::test]
async fn reviewed_mysql_query_waits_for_the_source_head_on_reversed_target_arrival() -> Result<()> {
    let fixture = StreamingFixture::load(true).await?;
    let project = fixture.directory.path().join(".traffic-e2e");
    std::fs::write(
        project.join("project.yaml"),
        "project:\n  policy: .traffic-e2e/policy.yaml\n",
    )?;
    std::fs::write(
        project.join("policy-reviewed.yaml"),
        "version: 2\nrequest_matching:\n  lookup:\n    kind: mysql_query\n    database: app\n    sql: SELECT id FROM grants WHERE group_id = ?\n",
    )?;
    let policy =
        traffic_engine_verification::policy::runtime::ReplayPolicyRuntime::load_with_sources(
            &project.join("policy.yaml"),
            &Default::default(),
            false,
        )?;
    fixture
        .runtime
        .state
        .lock()
        .await
        .native
        .install_contracts(std::sync::Arc::new(policy.request_contracts))?;
    let recorded = Uuid::new_v4();
    let second = "SELECT id FROM grants WHERE group_id = 27";
    fixture
        .install_session_schedule(
            vec![
                read(recorded, 1, SHARED, "first"),
                read(recorded, 2, second, "second"),
            ],
            None,
            |events| events,
        )
        .await?;
    let (mut left, left_task) = connect_mysql(&fixture.runtime).await;
    let (mut right, right_task) = connect_mysql(&fixture.runtime).await;
    send_query(&mut right, second).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(75), right.peek(&mut [0]))
            .await
            .is_err()
    );
    send_query(&mut left, SHARED).await;
    receive_result(&mut left, "first").await;
    receive_result(&mut right, "second").await;
    assert!(fixture.timeline.complete());
    drop((left, right));
    left_task.await??;
    right_task.await??;
    Ok(())
}

#[tokio::test]
async fn mysql_scalar_in_reordering_does_not_infer_identity_mapping() -> Result<()> {
    let fixture = StreamingFixture::load(true).await?;
    let source = "SELECT id FROM grants WHERE owner IN ('one','two','three') AND id IN (1,2)";
    let reordered = "SELECT id FROM grants WHERE owner IN ('two','three','one') AND id IN (2,1)";
    fixture
        .install_session_schedule(
            vec![read(Uuid::new_v4(), 1, source, "result")],
            None,
            |events| events,
        )
        .await?;
    let (mut client, task) = connect_mysql(&fixture.runtime).await;
    send_query(&mut client, reordered).await;
    receive_result(&mut client, "result").await;
    assert!(fixture.timeline.complete());
    assert!(
        fixture
            .runtime
            .state
            .lock()
            .await
            .policy_inferences()
            .is_empty()
    );
    drop(client);
    task.await??;
    Ok(())
}

#[tokio::test]
async fn reversed_waiters_get_their_mysql_result_before_the_blocked_successor_arrives() -> Result<()>
{
    let fixture = source("id").await?;
    let (mut left, left_task) = connect_mysql(&fixture.runtime).await;
    let (mut right, right_task) = connect_mysql(&fixture.runtime).await;
    // The right handler receives the first recorded copy, then waits for C.
    send_query(&mut right, SHARED).await;
    receive_result(&mut right, "id").await;
    send_query(&mut right, C).await;
    wait_parked(&fixture).await?;

    send_query(&mut left, SHARED).await;
    receive_result(&mut left, "id").await;
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 6);
    send_query(&mut left, B).await;
    receive_result(&mut left, "name").await;
    receive_result(&mut right, "version").await;
    finish(&fixture, 4).await?;
    drop((left, right));
    left_task.await??;
    right_task.await??;
    Ok(())
}

#[tokio::test]
async fn stalled_duplicate_mysql_read_returns_its_own_result() -> Result<()> {
    let fixture = source("other_id").await?;
    let (mut left, left_task) = connect_mysql(&fixture.runtime).await;
    let (mut right, right_task) = connect_mysql(&fixture.runtime).await;
    send_query(&mut left, SHARED).await;
    receive_result(&mut left, "id").await;
    send_query(&mut right, SHARED).await;
    tokio::time::timeout(
        Duration::from_secs(1),
        receive_result(&mut right, "other_id"),
    )
    .await?;
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 6);
    send_query(&mut left, B).await;
    receive_result(&mut left, "name").await;
    send_query(&mut right, C).await;
    receive_result(&mut right, "version").await;
    finish(&fixture, 4).await?;
    drop((left, right));
    left_task.await??;
    right_task.await??;
    Ok(())
}

#[tokio::test]
async fn stalled_mysql_reply_can_unblock_primary_response_headers() -> Result<()> {
    primary_response_waits_for_duplicate_read(false).await
}

#[tokio::test]
async fn stalled_mysql_request_can_match_before_primary_response_headers() -> Result<()> {
    primary_response_waits_for_duplicate_read(true).await
}

async fn primary_response_waits_for_duplicate_read(before_admission: bool) -> Result<()> {
    let mut fixture = StreamingFixture::new().await?;
    let http_headers = if before_admission {
        fixture.primary_response_before_dependency = Some(1);
        6
    } else {
        7
    };
    fixture
        .install_session_schedule(
            vec![
                read(Uuid::new_v4(), 1, SHARED, "id"),
                read(Uuid::new_v4(), 1, SHARED, "later_id"),
            ],
            None,
            |mut events| {
                if before_admission {
                    return events;
                }
                let index = events
                    .iter()
                    .position(|event| event.source.sequence == http_headers)
                    .unwrap();
                for event in &mut events[index..] {
                    event.source.sequence += 1;
                    event.source.offset_micros += 1;
                    event.receipt_start = event.receipt_start.map(|start| start + 1);
                }
                events.insert(
                    index,
                    StreamEvent {
                        source: SourceEvent {
                            sequence: http_headers,
                            offset_micros: http_headers,
                            dependency_sequence: 0,
                            kind: EventKind::PrimaryResponseHeaders,
                        },
                        receipt_start: None,
                    },
                );
                events
            },
        )
        .await?;

    let (mut first, first_task) = connect_mysql(&fixture.runtime).await;
    let (mut waiting, waiting_task) = connect_mysql(&fixture.runtime).await;
    send_query(&mut first, SHARED).await;
    receive_result(&mut first, "id").await;

    // The Target HTTP handler needs this copy's result before it can send headers.
    send_query(&mut waiting, SHARED).await;
    tokio::time::timeout(
        Duration::from_secs(1),
        receive_result(&mut waiting, "later_id"),
    )
    .await?;
    assert_eq!(fixture.timeline.expected().unwrap().sequence, http_headers);
    fixture.timeline.commit_driver(http_headers)?;
    finish(&fixture, 2).await?;

    drop((first, waiting));
    first_task.await??;
    waiting_task.await??;
    Ok(())
}

#[tokio::test]
async fn stalled_duplicate_mysql_read_uses_the_first_source_copy_before_its_predecessor()
-> Result<()> {
    let fixture = StreamingFixture::new().await?;
    let lane = Uuid::new_v4();
    fixture
        .install_session_schedule(
            vec![
                read(lane, 1, SHARED, "id"),
                read(lane, 2, B, "name"),
                read(lane, 3, SHARED, "repeated_id"),
                // This copy has no predecessor, but comes after the earlier duplicate.
                read(Uuid::new_v4(), 1, SHARED, "next_id"),
            ],
            None,
            |events| events,
        )
        .await?;

    let (mut first, first_task) = connect_mysql(&fixture.runtime).await;
    let (mut waiting, waiting_task) = connect_mysql(&fixture.runtime).await;
    send_query(&mut first, SHARED).await;
    receive_result(&mut first, "id").await;

    send_query(&mut waiting, SHARED).await;
    tokio::time::timeout(
        Duration::from_secs(1),
        receive_result(&mut waiting, "repeated_id"),
    )
    .await?;
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 6);

    // The first query on this handler must return before it can issue B.
    send_query(&mut waiting, B).await;
    receive_result(&mut waiting, "name").await;
    send_query(&mut waiting, SHARED).await;
    receive_result(&mut waiting, "next_id").await;
    finish(&fixture, 4).await?;

    drop((first, waiting));
    first_task.await??;
    waiting_task.await??;
    Ok(())
}

#[tokio::test]
async fn stalled_duplicate_mysql_reply_unblocks_requests_with_checkpoints() -> Result<()> {
    let mut fixture = StreamingFixture::new().await?;
    fixture.timeline = SequenceRuntime::streaming_session(Some(Duration::ZERO), [6, 11]);
    let left_lane = Uuid::new_v4();
    fixture
        .install_session_schedule(
            vec![
                read(left_lane, 1, SHARED, "id"),
                read(left_lane, 2, B, "name"),
                read(left_lane, 3, C, "version"),
                read(Uuid::new_v4(), 1, SHARED, "id"),
            ],
            None,
            |events| events,
        )
        .await?;

    let (mut left, left_task) = connect_mysql(&fixture.runtime).await;
    let (mut right, right_task) = connect_mysql(&fixture.runtime).await;
    // The right handler arrives first and receives the left handler's recorded copy.
    send_query(&mut right, SHARED).await;
    receive_result(&mut right, "id").await;
    send_query(&mut left, SHARED).await;
    tokio::time::timeout(Duration::from_secs(1), receive_result(&mut left, "id")).await?;

    assert_eq!(fixture.timeline.expected().unwrap().sequence, 6);
    assert!(fixture.timeline.event_is_gated(6));
    assert!(fixture.timeline.event_is_gated(11));
    // The left handler can now reach each checkpoint before issuing its next read.
    fixture.timeline.release_request_gate(6)?;
    send_query(&mut left, B).await;
    receive_result(&mut left, "name").await;
    if let Some(wait) = fixture.timeline.wait_for_frontier(11) {
        tokio::time::timeout(Duration::from_secs(1), wait.changed()).await?;
    }
    fixture.timeline.release_request_gate(11)?;
    send_query(&mut left, C).await;
    receive_result(&mut left, "version").await;
    finish(&fixture, 4).await?;
    drop((left, right));
    left_task.await??;
    right_task.await??;
    Ok(())
}
