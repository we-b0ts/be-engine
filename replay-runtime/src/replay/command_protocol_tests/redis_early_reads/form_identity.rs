use super::*;
use traffic_model::observation::{RequestObservation, RequestScope};
use traffic_policy_value::host::ValueRuleHost;
use traffic_protocol_http::observation::REQUEST_META_HEADER;
use traffic_protocol_redis::{encode_array, observation::encode_prefix};

#[tokio::test]
async fn form_request_reuses_an_identity_committed_by_an_earlier_redis_case() -> Result<()> {
    replay_http_identity("POST", false).await
}

#[tokio::test]
async fn form_request_commits_a_declared_identity_on_its_first_occurrence() -> Result<()> {
    replay_http_identity("POST", true).await
}

#[tokio::test]
async fn query_request_reuses_a_redis_identity_under_a_different_field_name() -> Result<()> {
    replay_http_identity("GET", false).await
}

async fn replay_http_identity(method: &str, http_first: bool) -> Result<()> {
    let fixture = Fixture::new().await?;
    let path = fixture.directory.path().join(".traffic-e2e/policy.yaml");
    std::fs::write(
        &path,
        "format: traffic-policy/v3\njson:\n  fields:\n    /verifier: {kind: identity, formats: [{base64url: 16}]}\n",
    )?;
    let policy =
        traffic_engine_verification::policy::runtime::ReplayPolicyRuntime::load_with_sources(
            &path,
            &Default::default(),
            false,
        )?;
    let contracts = std::sync::Arc::new(policy.request_contracts);
    fixture
        .runtime
        .state
        .lock()
        .await
        .native
        .install_contracts(contracts.clone())?;
    let observation = || RequestObservation {
        scope: RequestScope::Case {
            case_id: Uuid::new_v4(),
        },
        task_id: Uuid::new_v4(),
        operation_id: Uuid::new_v4(),
    };
    let (redis_case, http_case) = (observation(), observation());
    let (mut redis, redis_ref, kind) = exchange(
        Uuid::new_v4(),
        "SET",
        &["session", r#"{"verifier":"source0123456789"}"#],
        b"+OK\r\n",
        "simple_string",
    );
    redis["observation"] = serde_json::to_value(redis_case)?;
    let id = Uuid::new_v4();
    let field = if http_first { "verifier" } else { "field-a" };
    let source_fields = format!("code=fixed&{field}=source0123456789");
    let target_fields = format!("code=fixed&{field}=target0123456789");
    let (source_uri, target_uri, source_body, target_body, headers) = if method == "GET" {
        (
            format!("/token?{source_fields}"),
            format!("/token?{target_fields}"),
            String::new(),
            String::new(),
            json!({"host":["api.test"]}),
        )
    } else {
        (
            "/token".into(),
            "/token".into(),
            source_fields,
            target_fields,
            json!({"host":["api.test"],"content-type":["application/x-www-form-urlencoded"]}),
        )
    };
    let http = json!({
        "id": id,
        "event_type": "http_exchange",
        "scheme": "http",
        "authority": "api.test:80",
        "method": method,
        "uri": source_uri,
        "observation": http_case,
        "request_headers": headers,
        "request_body": capture_json(source_body.as_bytes()),
        "response_status": 200,
        "response_headers": {},
        "response_body": capture_json(b"issued")
    });
    let redis_event = (redis, redis_ref, kind);
    let http_event = (http, ProtocolRef::exchange("http", id), EventKind::Request);
    fixture
        .install(if http_first {
            vec![http_event, redis_event]
        } else {
            vec![redis_event, http_event]
        })
        .await?;

    if http_first {
        exchange_http(&fixture, http_case, method, &target_uri, &target_body).await?;
    } else {
        exchange_redis(&fixture, redis_case).await?;
    }
    assert!(contracts.knows_identity_value(
        "session",
        &json!("source0123456789"),
        &json!("target0123456789")
    )?);
    let policy = contracts.document_policy(Default::default()).unwrap();
    assert_eq!(
        policy.session_string_identity_match("source0123456789", "otherx0123456789"),
        Some(false)
    );
    assert_eq!(
        policy.session_string_identity_match("otherx0123456789", "target0123456789"),
        Some(false)
    );
    if http_first {
        exchange_redis(&fixture, redis_case).await?;
    } else {
        exchange_http(&fixture, http_case, method, &target_uri, &target_body).await?;
    }
    assert!(fixture.timeline.complete());
    Ok(())
}

async fn exchange_redis(fixture: &Fixture, case: RequestObservation) -> Result<()> {
    let (mut redis, redis_task) = fixture.connect().await?;
    let mut request = encode_prefix(&case);
    request.extend(encode_array(&[
        b"SET",
        b"session",
        br#"{"verifier":"target0123456789"}"#,
    ]));
    redis.write_all(&request).await?;
    receive(&mut redis, b"+OK\r\n").await?;
    drop(redis);
    redis_task.await??;
    Ok(())
}

async fn exchange_http(
    fixture: &Fixture,
    case: RequestObservation,
    method: &str,
    uri: &str,
    body: &str,
) -> Result<()> {
    let (mut http, http_task) = fixture
        .connect_target(ReplayTarget {
            host: "api.test".into(),
            port: 80,
            fake_ip: "198.18.0.1".parse()?,
            protocol: ReplayProtocol::new(traffic_protocol::ProtocolId::new("http")),
        })
        .await?;
    let RequestScope::Case { case_id } = case.scope else {
        unreachable!()
    };
    let content_type = if body.is_empty() {
        ""
    } else {
        "Content-Type: application/x-www-form-urlencoded\r\n"
    };
    let request = format!(
        "{method} {uri} HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\
         {content_type}Content-Length: {}\r\n\
         {REQUEST_META_HEADER}: {case_id} {} {}\r\n\r\n{body}",
        body.len(),
        case.task_id,
        case.operation_id
    );
    http.write_all(request.as_bytes()).await?;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), http.read_to_end(&mut response)).await??;
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with(b"issued"));
    http_task.await??;
    Ok(())
}
