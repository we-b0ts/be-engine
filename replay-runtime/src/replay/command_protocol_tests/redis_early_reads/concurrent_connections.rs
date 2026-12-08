use super::*;

#[tokio::test]
async fn disconnected_redis_read_cannot_claim_a_later_source_request() -> Result<()> {
    let mut fixture = Fixture::new().await?;
    fixture.primary_response_before_dependency = Some(0);
    fixture
        .install(vec![exchange(
            Uuid::new_v4(),
            "GET",
            &["grant"],
            FIRST,
            "bulk_string",
        )])
        .await?;
    let command = traffic_protocol_redis::encode_array(&[b"GET", b"grant"]);
    let (mut stale, stale_task) = fixture.connect().await?;
    stale.write_all(&command).await?;
    let endpoint = traffic_protocol::connection::Endpoint {
        host: "redis.internal".into(),
        port: 6379,
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let state = fixture.runtime.state.lock().await;
            let pending = &state.session_events.as_ref().unwrap().pending_requests;
            if !pending
                .candidates(
                    traffic_protocol::ProtocolId::new("redis"),
                    &endpoint,
                    None,
                    1,
                )
                .is_empty()
            {
                break;
            }
            drop(state);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .context("the first GET was not observed")?;
    drop(stale);
    tokio::time::timeout(Duration::from_secs(1), stale_task)
        .await
        .context("the disconnected client kept a GET pending")???;

    let (mut live, live_task) = fixture.connect().await?;
    live.write_all(&command).await?;
    fixture.timeline.commit_driver(1)?;
    receive(&mut live, FIRST).await?;
    drop(live);
    live_task.await??;
    assert!(fixture.timeline.complete());
    Ok(())
}

#[tokio::test]
async fn stalled_duplicate_reads_each_get_their_own_recorded_reply() -> Result<()> {
    use EventKind::{Request, ResponseEnd, ResponseEndStarted};
    let fixture = Fixture::new().await?;
    let head_reply = b"*2\r\n$-1\r\n$-1\r\n";
    let get = |reply| exchange(Uuid::new_v4(), "GET", &["grant"], reply, "bulk_string");
    fixture
        .install_schedule(
            vec![
                exchange(Uuid::new_v4(), "MGET", &["x", "y"], head_reply, "array"),
                get(FIRST),
                get(SECOND),
            ],
            |_| {
                vec![
                    event(1, 1, Request, None),
                    event(4, 4, Request, None),
                    event(5, 4, ResponseEndStarted, None),
                    event(6, 4, ResponseEnd, Some(5)),
                    event(7, 7, Request, None),
                    event(8, 7, ResponseEndStarted, None),
                    event(9, 7, ResponseEnd, Some(8)),
                    event(10, 1, ResponseEndStarted, None),
                    event(11, 1, ResponseEnd, Some(10)),
                ]
            },
        )
        .await?;
    let (mut client, client_task) = fixture.connect().await?;
    let (mut head, head_task) = fixture.connect().await?;
    client
        .write_all(&traffic_protocol_redis::encode_array(&[b"GET", b"grant"]))
        .await?;
    receive(&mut client, FIRST).await?;
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 1);
    head.write_all(&traffic_protocol_redis::encode_array(&[
        b"MGET", b"x", b"y",
    ]))
    .await?;
    request(&mut client, &["GET", "grant"], SECOND).await;
    receive(&mut head, head_reply).await?;
    drop((head, client));
    head_task.await??;
    client_task.await??;
    assert!(fixture.timeline.complete());
    Ok(())
}

#[tokio::test]
async fn concurrent_redis_connections_preserve_the_reply_to_an_identical_read() -> Result<()> {
    use EventKind::{Request, ResponseEnd, ResponseEndStarted};
    for repeated_reply in [FIRST, SECOND] {
        let fixture = Fixture::new().await?;
        let (left, right) = (Uuid::new_v4(), Uuid::new_v4());
        let grant = |lane, result| exchange(lane, "GET", &["grant"], result, "bulk_string");
        let mut head = exchange(left, "MGET", &["x", "y"], b"*2\r\n$-1\r\n$-1\r\n", "array");
        head.0["sequence"] = json!(2);
        head.1 = ProtocolRef::connection("redis", left, 2);
        fixture
            .install_schedule(
                vec![grant(left, FIRST), head, grant(right, repeated_reply)],
                |_| {
                    vec![
                        event(1, 1, Request, None),
                        event(2, 1, ResponseEndStarted, None),
                        event(3, 1, ResponseEnd, Some(2)),
                        event(4, 4, Request, None),
                        event(7, 7, Request, None),
                        event(8, 7, ResponseEndStarted, None),
                        event(9, 7, ResponseEnd, Some(8)),
                        event(10, 4, ResponseEndStarted, None),
                        event(11, 4, ResponseEnd, Some(10)),
                    ]
                },
            )
            .await?;
        let (mut first, first_task) = fixture.connect().await?;
        let (mut second, second_task) = fixture.connect().await?;
        request(&mut first, &["GET", "grant"], FIRST).await;
        second
            .write_all(&traffic_protocol_redis::encode_array(&[b"GET", b"grant"]))
            .await?;
        receive(&mut second, repeated_reply).await?;
        assert_eq!(fixture.timeline.expected().unwrap().sequence, 4);
        request(&mut first, &["MGET", "x", "y"], b"*2\r\n$-1\r\n$-1\r\n").await;
        drop((first, second));
        first_task.await??;
        second_task.await??;
        assert!(fixture.timeline.complete());
    }
    Ok(())
}

#[tokio::test]
async fn stalled_redis_read_can_use_the_completed_read_on_its_source_connection() -> Result<()> {
    const KEY: &str = "device:online:17:app-record-42";
    let cases = [
        (
            ["PUBLISH", "socketio", "rpc"],
            b":0\r\n".as_slice(),
            "integer",
            FIRST,
            KEY,
        ),
        (
            ["PUBLISH", "socketio", "rpc"],
            b":0\r\n".as_slice(),
            "integer",
            SECOND,
            "another-key",
        ),
        (
            ["SET", KEY, "b"],
            b"+OK\r\n".as_slice(),
            "simple_string",
            SECOND,
            KEY,
        ),
    ];
    for (head, head_reply, head_kind, second_reply, second_key) in cases {
        let fixture = Fixture::new().await?;
        let lane = Uuid::new_v4();
        let mut second = exchange(lane, "GET", &[second_key], second_reply, "bulk_string");
        second.0["sequence"] = json!(2);
        second.1 = ProtocolRef::connection("redis", lane, 2);
        fixture
            .install(vec![
                exchange(lane, "GET", &[KEY], FIRST, "bulk_string"),
                exchange(Uuid::new_v4(), head[0], &head[1..], head_reply, head_kind),
                second,
            ])
            .await?;

        let (mut first, first_task) = fixture.connect().await?;
        let (mut pending, pending_task) = fixture.connect().await?;
        request(&mut first, &["GET", KEY], FIRST).await;
        pending
            .write_all(&traffic_protocol_redis::encode_array(&[
                b"GET",
                second_key.as_bytes(),
            ]))
            .await?;
        if second_key == KEY {
            receive(&mut pending, second_reply).await?;
        } else {
            assert!(
                tokio::time::timeout(Duration::from_millis(30), pending.peek(&mut [0]))
                    .await
                    .is_err()
            );
        }
        assert_eq!(fixture.timeline.expected().unwrap().sequence, 4);
        request(&mut first, &head, head_reply).await;
        if second_key != KEY {
            receive(&mut pending, second_reply).await?;
        }
        drop((first, pending));
        first_task.await??;
        pending_task.await??;
        assert!(fixture.timeline.complete());
    }
    Ok(())
}
