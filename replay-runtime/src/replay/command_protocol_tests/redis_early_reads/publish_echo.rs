use super::*;

#[tokio::test]
async fn subscriber_receives_the_admitted_publishers_exact_wire_payload() -> Result<()> {
    let fixture = Fixture::load(true).await?;
    let subscriber = Uuid::new_v4();
    let id = Uuid::new_v4();
    let source = r#"{"id":"old"}"#;
    let target = r#"{  "id" : "new" }"#;
    let push = |payload: &str| {
        traffic_protocol_redis::encode_array(&[b"message", b"events", payload.as_bytes()])
    };
    fixture.install(vec![
        exchange(subscriber, "SUBSCRIBE", &["events"], CONFIRMED, "array"),
        exchange(Uuid::new_v4(), "PUBLISH", &["events", source], b":1\r\n", "integer"),
        (json!({
            "id": id, "event_type": "redis_pub_sub_push", "connection_id": subscriber,
            "subscription_sequence": 1, "target_host": "redis.internal", "target_port": 6379,
            "database": 0, "duration_ms": 0, "notification_kind": "message",
            "replay_safe": true, "response": capture_json(&push(source)),
        }), ProtocolRef::new("redis", json!({
            "exchange_id": id, "after": ProtocolRef::connection("redis", subscriber, 1),
        }))?, EventKind::Message)
    ]).await?;
    let (mut listener, listening) = fixture.connect().await?;
    request(&mut listener, &["SUBSCRIBE", "events"], CONFIRMED).await;
    let (mut publisher, publishing) = fixture.connect().await?;
    request(&mut publisher, &["PUBLISH", "events", target], b":1\r\n").await;
    receive(&mut listener, &push(target)).await?;
    drop((publisher, listener));
    publishing.await??;
    listening.await??;
    assert!(fixture.timeline.complete());
    Ok(())
}
