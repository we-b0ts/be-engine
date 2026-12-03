//! Two Target SQL connections reach an identical read in reversed order.
use super::super::redis_early_reads::Fixture as StreamingFixture;
use super::*;
use anyhow::Result;
use traffic_model::recording::ProtocolRef;
use traffic_protocol::{ProtocolId, connection::Endpoint};
use traffic_replay::EventKind;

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
    assert_eq!(packet(socket).await.unwrap().payload, [1]);
    let meta = packet(socket).await.unwrap().payload;
    let column = traffic_protocol_mysql::semantic::parse_column_definition(&meta).unwrap();
    assert_eq!(column.name, expected_column);
    for expected_packet in [3, 4] {
        let eof = packet(socket).await.unwrap();
        assert_eq!(eof.sequence_id, expected_packet);
        assert_eq!(eof.payload[0], 0xfe);
        assert_eq!(u16::from_le_bytes(eof.payload[3..5].try_into().unwrap()), 2);
    }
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

async fn finish(fixture: &StreamingFixture) -> Result<()> {
    if let Some(wait) = fixture.timeline.wait_for_frontier(u64::MAX) {
        tokio::time::timeout(Duration::from_secs(1), wait.changed()).await?;
    }
    assert!(fixture.timeline.complete());
    let state = fixture.runtime.state.lock().await;
    assert_eq!(state.native.snapshot()["mysql"].matched_count, 4);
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
    finish(&fixture).await?;
    drop((left, right));
    left_task.await??;
    right_task.await??;
    Ok(())
}

#[tokio::test]
async fn different_mysql_results_for_the_same_prefix_require_the_source_order() -> Result<()> {
    let fixture = source("other_id").await?;
    let (mut left, left_task) = connect_mysql(&fixture.runtime).await;
    let (mut right, right_task) = connect_mysql(&fixture.runtime).await;
    send_query(&mut left, SHARED).await;
    receive_result(&mut left, "id").await;
    send_query(&mut right, SHARED).await;
    wait_parked(&fixture).await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(25), right.peek(&mut [0]))
            .await
            .is_err()
    );
    send_query(&mut left, B).await;
    receive_result(&mut left, "name").await;
    receive_result(&mut right, "other_id").await;
    send_query(&mut right, C).await;
    receive_result(&mut right, "version").await;
    finish(&fixture).await?;
    drop((left, right));
    left_task.await??;
    right_task.await??;
    Ok(())
}
