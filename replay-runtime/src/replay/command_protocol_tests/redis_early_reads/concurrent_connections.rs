use super::*;

#[tokio::test]
async fn identical_ready_reads_with_distinct_results_wait_for_the_source_head() -> Result<()> {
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
    assert!(
        tokio::time::timeout(Duration::from_millis(30), client.peek(&mut [0]))
            .await
            .is_err()
    );
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 1);
    head.write_all(&traffic_protocol_redis::encode_array(&[
        b"MGET", b"x", b"y",
    ]))
    .await?;
    receive(&mut client, FIRST).await?;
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
        if repeated_reply == FIRST {
            receive(&mut second, repeated_reply).await?;
        } else {
            assert!(
                tokio::time::timeout(Duration::from_millis(30), second.peek(&mut [0]))
                    .await
                    .is_err()
            );
        }
        assert_eq!(fixture.timeline.expected().unwrap().sequence, 4);
        request(&mut first, &["MGET", "x", "y"], b"*2\r\n$-1\r\n$-1\r\n").await;
        if repeated_reply != FIRST {
            receive(&mut second, repeated_reply).await?;
        }
        drop((first, second));
        first_task.await??;
        second_task.await??;
        assert!(fixture.timeline.complete());
    }
    Ok(())
}
