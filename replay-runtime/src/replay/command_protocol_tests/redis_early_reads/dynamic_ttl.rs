use super::*;
use traffic_model::observation::{RequestObservation, RequestScope};
use traffic_protocol_redis::{encode_array, observation::encode_prefix};

#[tokio::test]
async fn redis_dynamic_ttl_replays_a_case_with_a_different_positive_ttl() -> Result<()> {
    check(
        "session:example:callback",
        "true",
        &["session:example:callback", "true", "EX", "599", "NX"],
        true,
    )
    .await
}

#[tokio::test]
async fn redis_dynamic_ttl_preserves_scope_and_the_other_redis_arguments() -> Result<()> {
    let value = r#"{"tag":"original"}"#;
    for (source, actual) in [
        ("other", ["other", value, "EX", "599", "NX"]),
        ("session:item", ["session:item", value, "EX", "0", "NX"]),
        ("session:item", ["session:item", value, "PX", "599", "NX"]),
        ("session:item", ["session:item", value, "EX", "599", "XX"]),
        (
            "session:item",
            ["session:item", r#"{"tag":"changed"}"#, "EX", "599", "NX"],
        ),
        ("session:item", ["other", value, "EX", "599", "NX"]),
    ] {
        check(source, value, &actual, false).await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_declared_dynamic_timestamp_composes_with_redis_ttl_matching() -> Result<()> {
    let now = chrono::Utc::now().timestamp();
    let source = json!({"event_at":now + 593,"tag":"original"}).to_string();
    for (target, matched) in [
        (json!({"event_at":now + 598,"tag":"original"}), true),
        (json!({"event_at":now + 660,"tag":"original"}), false),
        (
            json!({"event_at":(now + 598).to_string(),"tag":"original"}),
            false,
        ),
        (json!({"event_at":now + 598,"tag":"changed"}), false),
    ] {
        check(
            "session:item",
            &source,
            &["session:item", &target.to_string(), "EX", "598", "NX"],
            matched,
        )
        .await?;
    }
    Ok(())
}

async fn check(
    source_key: &str,
    source_value: &str,
    target_args: &[&str],
    should_match: bool,
) -> Result<()> {
    let fixture = Fixture::new().await?;
    let path = fixture.directory.path().join(".traffic-e2e/policy.yaml");
    std::fs::write(
        &path,
        "format: traffic-policy/v3
redis:
  dynamic_ttl_keys: ['session:*']
json:
  fields:
    /tag: {kind: exact}
    /event_at:
      kind: policy
      id: dynamic_timestamp
      options: {format: unix_seconds, max_difference_ms: 15000}
",
    )?;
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

    let case_id = Uuid::new_v4();
    let observation = RequestObservation {
        scope: RequestScope::Case { case_id },
        task_id: Uuid::new_v4(),
        operation_id: Uuid::new_v4(),
    };
    let (mut record, reference, kind) = exchange(
        Uuid::new_v4(),
        "SET",
        &[source_key, source_value, "EX", "593", "NX"],
        b"+OK\r\n",
        "simple_string",
    );
    record["observation"] = serde_json::to_value(observation)?;
    fixture.install(vec![(record, reference, kind)]).await?;

    let (mut client, serving) = fixture.connect().await?;
    let mut wire = encode_prefix(&observation);
    let args = std::iter::once(b"SET".as_slice())
        .chain(target_args.iter().map(|value| value.as_bytes()))
        .collect::<Vec<_>>();
    wire.extend(encode_array(&args));
    client.write_all(&wire).await?;
    if should_match {
        receive(&mut client, b"+OK\r\n").await?;
        drop(client);
        serving.await??;
        assert!(fixture.timeline.complete());
    } else {
        let mut first = [0];
        let reply = tokio::time::timeout(Duration::from_millis(75), client.read(&mut first)).await;
        assert!(
            !matches!(reply, Ok(Ok(1))) || first[0] == b'-',
            "Redis accepted {target_args:?} for {source_key}, first byte {:?}",
            char::from(first[0])
        );
        assert_eq!(
            fixture.timeline.expected().map(|event| event.sequence),
            Some(1)
        );
        serving.abort();
        let _ = serving.await;
    }
    Ok(())
}
