use super::*;

async fn generated_session() -> Result<Fixture> {
    let fixture = Fixture::new().await?;
    let path = fixture.directory.path().join(".traffic-e2e/policy.yaml");
    std::fs::write(&path, "format: traffic-policy/v3\n")?;
    let policy =
        traffic_engine_verification::policy::runtime::ReplayPolicyRuntime::load_with_sources(
            &path,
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
    Ok(fixture)
}

#[tokio::test]
async fn read_after_write_returns_recorded_bytes_when_json_spelling_changed() -> Result<()> {
    let fixture = generated_session().await?;
    let source = r#"{"id":"old"}"#;
    let target = r#"{  "id" : "old" }"#;
    let bulk = format!("${}\r\n{}\r\n", source.len(), source);
    fixture
        .install(vec![
            exchange(
                Uuid::new_v4(),
                "SET",
                &["item", source],
                b"+OK\r\n",
                "simple_string",
            ),
            exchange(
                Uuid::new_v4(),
                "GET",
                &["item"],
                bulk.as_bytes(),
                "bulk_string",
            ),
        ])
        .await?;
    let (mut client, task) = fixture.connect().await?;
    request(&mut client, &["SET", "item", target], b"+OK\r\n").await;
    request(&mut client, &["GET", "item"], bulk.as_bytes()).await;
    drop(client);
    task.await??;
    assert!(fixture.timeline.complete());
    Ok(())
}

#[tokio::test]
async fn subscriber_receives_recorded_bytes_after_an_equivalent_json_publish() -> Result<()> {
    let fixture = generated_session().await?;
    let subscriber = Uuid::new_v4();
    let id = Uuid::new_v4();
    let source = r#"{"id":"old"}"#;
    let target = r#"{  "id" : "old" }"#;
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
    receive(&mut listener, &push(source)).await?;
    drop((publisher, listener));
    publishing.await??;
    listening.await??;
    assert!(fixture.timeline.complete());
    Ok(())
}

#[tokio::test]
async fn reversed_rpc_publishes_on_one_wire_receive_their_own_callbacks() -> Result<()> {
    let fixture = Fixture::load(true).await?;
    let project = fixture.directory.path().join(".traffic-e2e");
    std::fs::write(
        project.join("project.yaml"),
        "project:\n  policy: .traffic-e2e/policy.yaml\n",
    )?;
    std::fs::write(
        project.join("policy-reviewed.yaml"),
        r#"
version: 2
request_matching:
  runtime-transcript:
    kind: redis_publish
    channel: events
    when:
      /event: runtime:rpc
      /data/0/method: runtime.tasks.transcript
    fields:
      /callback/2: {kind: identity, format: decimal}
      /data/0/request_id: {kind: identity, format: {hex: 32}}
      /data/0/payload/taskId: {kind: exact}
      /data/0/payload/workspacePath: {kind: exact}
      /host_id: {kind: identity, format: {hex: 32}}
"#,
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
    let subscriber = Uuid::new_v4();
    let source_host = Uuid::new_v4().simple().to_string();
    let target_host = Uuid::new_v4().simple().to_string();
    let publish = |host: &str, device: &str, task: &str, id: u64| {
        let mut payload = json!({"taskId": task});
        if task == "runtime-100002" {
            payload["workspacePath"] = json!("/work/second");
        }
        json!({
            "method": "emit", "event": "runtime:rpc", "host_id": host, "binary": false,
            "namespace": "/local-executor", "room": device, "skip_sid": null,
            "callback": [device, "/local-executor", id],
            "data": [{
                "method": "runtime.tasks.transcript",
                "request_id": Uuid::new_v4().simple().to_string(),
                "payload": payload
            }]
        })
        .to_string()
    };
    let callback = |host: &str, device: &str, id: u64, body: &str| {
        let payload = serde_json::to_vec(&json!({
            "method": "callback", "host_id": host, "sid": device,
            "namespace": "/local-executor", "id": id, "args": [body]
        }))?;
        Ok::<_, anyhow::Error>(traffic_protocol_redis::encode_array(&[
            b"message", b"events", &payload,
        ]))
    };
    let record_callback = |device, id, body| -> Result<_> {
        let exchange_id = Uuid::new_v4();
        Ok((
            json!({
                "id": exchange_id, "event_type": "redis_pub_sub_push",
                "connection_id": subscriber, "subscription_sequence": 1,
                "target_host": "redis.internal", "target_port": 6379,
                "database": 0, "duration_ms": 0, "notification_kind": "message",
                "replay_safe": true, "response": capture_json(&callback(&source_host, device, id, body)?),
            }),
            ProtocolRef::new(
                "redis",
                json!({
                    "exchange_id": exchange_id,
                    "after": ProtocolRef::connection("redis", subscriber, 1),
                }),
            )?,
            EventKind::Message,
        ))
    };
    let first = "runtime-100001";
    let second = "runtime-100002";
    let third = "runtime-100003";
    fixture
        .install_schedule(
            vec![
                exchange(subscriber, "SUBSCRIBE", &["events"], CONFIRMED, "array"),
                exchange(
                    Uuid::new_v4(),
                    "PUBLISH",
                    &["events", &publish(&source_host, "device", first, 1)],
                    b":1\r\n",
                    "integer",
                ),
                exchange(
                    Uuid::new_v4(),
                    "PUBLISH",
                    &["events", &publish(&source_host, "device", second, 2)],
                    b":2\r\n",
                    "integer",
                ),
                exchange(
                    Uuid::new_v4(),
                    "PUBLISH",
                    &["events", &publish(&source_host, "other-device", third, 1)],
                    b":3\r\n",
                    "integer",
                ),
                record_callback("device", 1, "first transcript")?,
                record_callback("device", 2, "second transcript")?,
                record_callback("other-device", 1, "third transcript")?,
            ],
            |mut events| {
                for event in &mut events[6..] {
                    // This pair is too far apart for the optimistic lookahead.
                    event.source.offset_micros += 150_000;
                }
                events
            },
        )
        .await?;

    let (mut listener, listening) = fixture.connect().await?;
    request(&mut listener, &["SUBSCRIBE", "events"], CONFIRMED).await;
    let (mut publisher, publishing) = fixture.connect().await?;
    let early = publish(&target_host, "device", second, 1);
    publisher
        .write_all(&traffic_protocol_redis::encode_array(&[
            b"PUBLISH",
            b"events",
            early.as_bytes(),
        ]))
        .await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(5), publisher.peek(&mut [0]))
            .await
            .is_err()
    );
    let head = publish(&target_host, "device", first, 2);
    publisher
        .write_all(&traffic_protocol_redis::encode_array(&[
            b"PUBLISH",
            b"events",
            head.as_bytes(),
        ]))
        .await?;

    receive(&mut publisher, b":2\r\n:1\r\n").await?;
    // The second device independently uses callback 1 on both sides.
    request(
        &mut publisher,
        &[
            "PUBLISH",
            "events",
            &publish(&target_host, "other-device", third, 1),
        ],
        b":3\r\n",
    )
    .await;
    receive(
        &mut listener,
        &callback(&target_host, "device", 2, "first transcript")?,
    )
    .await?;
    receive(
        &mut listener,
        &callback(&target_host, "device", 1, "second transcript")?,
    )
    .await?;
    receive(
        &mut listener,
        &callback(&target_host, "other-device", 1, "third transcript")?,
    )
    .await?;
    drop((publisher, listener));
    publishing.await??;
    listening.await??;
    assert!(fixture.timeline.complete());
    Ok(())
}
