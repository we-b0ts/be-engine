use std::time::Duration;

use super::*;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[tokio::test]
async fn primary_request_carries_observation_case_id() -> Result<()> {
    let root = tempfile::tempdir()?;
    let config = crate::test_session::config(root.path());
    std::fs::write(&config.replay_policy, "format: traffic-policy/v3\n")?;
    let dispatch =
        PrimaryDispatch::freeze(root.path(), "recording", &root.path().join("report.json"))?;
    let http = Http::new(&config, root.path(), root.path(), dispatch)?;
    let request = json!({
        "method": "GET", "uri": "/observed",
        "headers": {"x-traffic-e2e-case-id": ["old-value"]},
        "body": {"encoding": "utf8", "data": "", "truncated": false}
    });
    let case_id = Uuid::new_v4();
    let prepared = http
        .prepare(
            request,
            case_id,
            20,
            &SessionControl::new(root.path().join("unused")),
        )
        .await?;
    assert_eq!(
        prepared.outbound.headers()[CASE_ID_HEADER],
        case_id.to_string()
    );
    assert!(!prepared.headers.contains_key(CASE_ID_HEADER));
    Ok(())
}

#[test]
fn source_timestamp_is_normalized_for_replay_targets() {
    let recorded = json!({"timestamp":"2026-12-03T15:34:37.123456+08:00"});
    assert_eq!(
        source_timestamp_header(&recorded).unwrap(),
        "2026-12-03T07:34:37.123456Z"
    );
    assert!(source_timestamp_header(&json!({"timestamp":"invalid"})).is_none());
    assert!(source_timestamp_header(&json!({})).is_none());
}

#[tokio::test(start_paused = true)]
async fn interleaved_sequences_do_not_exhaust_the_shared_response_allowance() {
    let mut budget = ResponseBudget::new(Duration::from_secs(30), false);
    tokio::time::advance(Duration::from_secs(33)).await;
    budget
        .wait(tokio::time::sleep(Duration::from_secs(20)))
        .await
        .unwrap();
    tokio::time::advance(Duration::from_secs(60)).await;

    let start = Instant::now();
    assert!(budget.wait(std::future::pending::<()>()).await.is_err());
    assert!(start.elapsed().abs_diff(Duration::from_secs(10)) <= Duration::from_millis(2));
}

#[tokio::test(start_paused = true)]
async fn readiness_budget_starts_at_dispatch() {
    let mut budget = ResponseBudget::new(Duration::from_secs(30), true);
    tokio::time::advance(Duration::from_secs(33)).await;

    let start = Instant::now();
    assert!(budget.wait(std::future::pending::<()>()).await.is_err());
    assert!(start.elapsed() <= Duration::from_millis(1));
}

#[tokio::test]
async fn primary_stream_observes_source_parts_across_target_chunks() {
    let mut response = target_stream().await;
    response.part(1, b"a").await.unwrap();
    response.part(2, b"bcde").await.unwrap();
    response.end().await.unwrap();
}

#[tokio::test]
async fn primary_sse_compares_ping_shape_and_keeps_business_parts_exact() {
    let source = b": ping - 2026-12-04 03:30:53.970082+00:00\r\n\r\n";
    let valid = b": ping - 2026-12-05 17:12:24.151601+00:00\r\n\r\n";
    let invalid = b": ping - 2026-12-05 17:12:xx.151601+00:00\r\n\r\n";
    for (ping, should_match) in [(valid, true), (invalid, false)] {
        let body = [ping.as_slice(), b"data: x\r\n\r\n"].concat();
        let mut wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        wire.extend_from_slice(&body);
        let mut response = target_response(
            wire.into(),
            json!({"status":200,"headers":{"content-type":["text/event-stream"]}}),
            128,
        )
        .await;
        assert_eq!(response.part(1, source).await.is_ok(), should_match);
        if should_match {
            assert!(response.part(2, b"data: y\r\n\r\n").await.is_err());
        }
    }
}

#[tokio::test]
async fn primary_stream_rejects_bytes_beyond_the_recorded_end() {
    let mut response = target_stream().await;
    response.part(1, b"abcd").await.unwrap();
    let error = response.end().await.expect_err("unrecorded response byte");
    assert!(error.to_string().contains("extra primary stream data"));
}

#[tokio::test]
async fn source_ingress_failure_ends_the_exchange_when_target_returned_headers() {
    let opened = opened_target_response(Bytes::from_static(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    ))
    .await;
    assert_eq!(opened.response.status(), hyper::StatusCode::OK);
    let exchange = Exchange {
        request: ReplayRequest::from_owned(
            json!({"method": "GET", "uri": "/stream"}),
            Path::new("request.json"),
        )
        .unwrap(),
        headers: Default::default(),
        sent_at: Utc::now(),
        budget: ResponseBudget::new(Duration::from_secs(2), false),
        probe: false,
        dispatch_before: None,
        incoming: Some(tokio::spawn(async { Ok(opened) })),
        response: None,
    };
    let mut detached_requests = JoinSet::new();
    exchange
        .cancel(7, "source_request_failed", &mut detached_requests)
        .await
        .unwrap();
    detached_requests.join_next().await.unwrap().unwrap();
}

#[tokio::test]
async fn source_ingress_failure_allows_target_to_finish_after_the_cancel() {
    let (release, wait) = tokio::sync::oneshot::channel();
    let (finished, completion) = tokio::sync::oneshot::channel();
    let incoming = tokio::spawn(async move {
        wait.await?;
        let opened = opened_target_response(Bytes::from_static(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone",
        ))
        .await;
        let _ = finished.send(());
        Ok(opened)
    });
    let exchange = Exchange {
        request: ReplayRequest::from_owned(
            json!({"method": "GET", "uri": "/stream"}),
            Path::new("request.json"),
        )
        .unwrap(),
        headers: Default::default(),
        sent_at: Utc::now(),
        budget: ResponseBudget::new(Duration::from_secs(2), false),
        probe: false,
        dispatch_before: Some(5),
        incoming: Some(incoming),
        response: None,
    };
    let mut detached_requests = JoinSet::new();
    exchange
        .cancel(7, "source_request_failed", &mut detached_requests)
        .await
        .unwrap();
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), completion)
        .await
        .unwrap()
        .unwrap();
    detached_requests.join_next().await.unwrap().unwrap();
}

#[tokio::test]
async fn source_ingress_failure_cancels_a_request_held_until_a_later_dependency() -> Result<()> {
    let (mut sender, receiver) = tokio::sync::oneshot::channel::<()>();
    let exchange = Exchange {
        request: ReplayRequest::from_owned(
            json!({"method": "GET", "uri": "/stream"}),
            Path::new("request.json"),
        )
        .unwrap(),
        headers: Default::default(),
        sent_at: Utc::now(),
        budget: ResponseBudget::new(Duration::from_secs(2), false),
        probe: false,
        dispatch_before: Some(8),
        incoming: Some(tokio::spawn(async move {
            receiver.await?;
            unreachable!("cancelled request must not dispatch");
        })),
        response: None,
    };
    let mut detached_requests = JoinSet::new();
    exchange
        .cancel(7, "source_request_failed", &mut detached_requests)
        .await?;
    assert!(detached_requests.is_empty());
    tokio::time::timeout(Duration::from_secs(2), sender.closed()).await?;
    Ok(())
}

#[tokio::test]
async fn complete_primary_response_returns_validated_identity_pairs() -> Result<()> {
    check_response_reference(
        "60d38eef-8268-4731-8f59-3cba44648a10",
        "d0989564-070d-450a-ae69-f98c2110ed25",
        false,
    )
    .await?;
    check_response_reference("1234567890123456789", "2345678901234567890", true).await
}

async fn check_response_reference(source_id: &str, target_id: &str, declared: bool) -> Result<()> {
    let directory = tempfile::tempdir()?;
    let policy = directory.path().join("policy.yaml");
    let rule = if declared {
        "    /session_id: {kind: identity, formats: [decimal]}"
    } else {
        ""
    };
    std::fs::write(
        &policy,
        format!(
            "format: traffic-policy/v3\njson:\n  fields:\n    /stable: {{kind: exact}}\n{rule}\n"
        ),
    )?;
    let assertions = ResponseAssertionRuntime::load(&policy)?;
    let request = ReplayRequest::from_owned(
        json!({"method":"POST", "uri":"/sessions", "timestamp":Utc::now()}),
        Path::new("request.json"),
    )?;
    let source = json!({"session_id":source_id, "stable":"yes"}).to_string();
    for (expected_id, stable) in [(target_id, "yes"), (source_id, "yes"), (target_id, "bad")] {
        let body = json!({"session_id":expected_id, "stable":stable}).to_string();
        let length = body.len();
        let wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n{body}"
        );
        let mut response = target_response(
            wire.into(),
            json!({
                "status": 200,
                "headers": {"content-type":["application/json"], "content-length":[length.to_string()]},
            }),
            4096,
        )
        .await;
        response.part(1, source.as_bytes()).await?;
        response.end().await?;
        let mut references = ResponseReferences::default();
        let verified = response.verify(
            Verification {
                id: Uuid::new_v4(),
                request: &request,
                request_headers: &Default::default(),
                request_sent_at: Utc::now(),
                source: directory.path(),
                policy: &policy,
                assertions: &assertions,
            },
            &mut references,
        );
        let mut next = format!("/sessions/{source_id}/poll").parse()?;
        references.rewrite(&mut next, None, &Default::default())?;
        let next_id = if declared && stable == "yes" {
            expected_id
        } else {
            source_id
        };
        assert_eq!(next.path(), format!("/sessions/{next_id}/poll"));
        if !declared {
            if stable == "yes" && source_id == expected_id {
                let result = verified?;
                assert!(result.identities.is_empty() && result.inferences.is_empty());
            } else {
                assert!(verified.is_err());
            }
            continue;
        }
        if stable == "yes" {
            let verified = verified?;
            assert_eq!(
                verified.inferences.is_empty(),
                declared || source_id == expected_id
            );
            assert_eq!(verified.identities.len(), 1);
            let pair = &verified.identities[0];
            assert_eq!(pair.position.is_none(), declared);
            assert_eq!(pair.source == pair.target, source_id == expected_id);
            assert_eq!(pair.source.contains(source_id), declared);
        } else {
            let message = verified.err().unwrap().to_string();
            assert!(
                message.contains("ValueMismatch at \"/stable\""),
                "{message}"
            );
            assert!(!message.contains(stable), "{message}");
        }
    }
    Ok(())
}

async fn target_stream() -> Response {
    target_response(
        Bytes::from_static(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n3\r\ncde\r\n0\r\n\r\n"),
        json!({"headers":{"content-type":["text/event-stream"]}, "status":200}),
        32,
    )
    .await
}

async fn target_response(wire: Bytes, expected: Value, limit: usize) -> Response {
    let response = opened_target_response(wire).await;
    assert_eq!(response.response.status(), hyper::StatusCode::OK);
    Response::begin(expected, response, limit).unwrap()
}

async fn opened_target_response(wire: Bytes) -> Opened {
    response_with_receipt(wire).await.0
}

#[tokio::test]
async fn proxy_can_finish_writing_before_the_next_primary_part() -> Result<()> {
    const SIZE: usize = 16 * 1024 * 1024;
    let mut wire = format!("HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\n\r\n").into_bytes();
    wire.resize(wire.len() + SIZE, b'x');
    let (opened, receipt) = response_with_receipt(wire.into()).await;
    let mut response = Response::begin(json!({"headers":{}}), opened, SIZE)?;
    response.part(1, b"x").await?;
    tokio::time::timeout(Duration::from_secs(5), receipt).await??;
    response.part(2, &vec![b'x'; SIZE - 1]).await?;
    response.end().await
}

async fn response_with_receipt(wire: Bytes) -> (Opened, tokio::sync::oneshot::Receiver<()>) {
    let (done, receipt) = tokio::sync::oneshot::channel();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(stream.read_u8().await.unwrap());
        }
        stream.write_all(&wire).await.unwrap();
        let _ = done.send(());
        stream.shutdown().await.unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    let request = Request::builder()
        .uri(format!("http://{addr}/stream"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let opened = tokio::time::timeout_at(deadline, request_target(request, deadline, false))
        .await
        .unwrap()
        .unwrap();
    (opened, receipt)
}

#[tokio::test]
async fn live_json_reuses_checked_headers_and_keeps_difference_evidence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let policy = dir.path().join("policy.yaml");
    std::fs::write(&policy, "format: traffic-policy/v3\n")?;
    let assertions = ResponseAssertionRuntime::load_for_session(&policy)?;
    let request = ReplayRequest::from_owned(
        json!({"method":"GET", "uri":"/items", "timestamp":Utc::now()}),
        Path::new("request.json"),
    )?;
    let request_headers = Default::default();
    let id = Uuid::new_v4();
    let sent = Utc::now();
    let verification = || Verification {
        id,
        request: &request,
        request_headers: &request_headers,
        request_sent_at: sent,
        source: dir.path(),
        policy: &policy,
        assertions: &assertions,
    };
    let text = "x".repeat(1024 * 1024);
    let source = format!(r#"{{"text":"{text}","id":7,"note":null}}"#);
    for (index, target) in [
        source.clone(),
        format!(r#"{{ "note":null, "id":7,"text":"{text}"}}"#),
        source.replace(r#","note":null"#, ""),
        source.replace(r#""id":7"#, r#""id":8"#),
    ]
    .into_iter()
    .enumerate()
    {
        let direct = assertions
            .verify_session_json("GET", "/example", source.as_bytes(), target.as_bytes())
            .expect("plain JSON is conclusive")?;
        assert_eq!(direct.len(), usize::from(index >= 2));
        let length = target.len();
        let wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n{target}"
        );
        let mut response = target_response(wire.into(), json!({
            "status":200, "headers":{"content-type":["application/json"],"content-length":[length.to_string()]}
        }), 2 * 1024 * 1024).await;
        let headers = response.verify_headers(verification())?;
        for (part, bytes) in source.as_bytes().chunks(65536).enumerate() {
            response.part(part as u64, bytes).await?;
        }
        response.end().await?;
        let values = response.verify(verification(), &mut ResponseReferences::default())?;
        assert!(headers.is_empty());
        assert_eq!(values.findings, direct);
        assert!(values.identities.is_empty());
        assert!(values.inferences.is_empty());
    }
    Ok(())
}

#[test]
fn completed_json_exposes_independent_sibling_and_optional_differences() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let policy = dir.path().join("policy.yaml");
    std::fs::write(&policy, "format: traffic-policy/v3\n")?;
    let assertions = ResponseAssertionRuntime::load_for_session(&policy)?;
    let source =
        br#"{"a/b~":23,"items":[{"valid":true},{"price":56}],"note":null,"tag":"private"}"#;
    let target = br#"{"a/b~":42,"items":[{"valid":false},{"price":"USD"}],"extra":2}"#;
    let differences = assertions
        .verify_session_json("GET", "/example", source, target)
        .expect("plain JSON")?;
    assert_eq!(differences.len(), 6);
    let evidence = serde_json::to_string(&differences)?;
    for pointer in [
        "/a~1b~0",
        "/items/0/valid",
        "/items/1/price",
        "/note",
        "/tag",
        "/extra",
    ] {
        assert!(evidence.contains(pointer), "{evidence}");
    }
    assert!(!evidence.contains("private"));
    assert!(!evidence.contains("USD"));
    Ok(())
}

mod websocket;

#[tokio::test]
async fn registered_body_owner_and_other_routes_stay_independent_on_the_wire() -> Result<()> {
    use crate::primary_protocol::assertion::ResponseBlocker;
    let dir = tempfile::tempdir()?;
    let policy = dir.path().join("policy.yaml");
    std::fs::write(
        &policy,
        r#"format: traffic-policy/v3
api:
  GET /events/*:
    response:
      body:
        codec:
          kind: protobuf
          fields:
            /count: {field_path: [1], field_type: uint64}
"#,
    )?;
    let assertions = ResponseAssertionRuntime::load_for_session(&policy)?;
    let request_headers = Default::default();
    for (method, uri, payload) in [
        ("GET", "/items", false),
        ("GET", "/events/7?format=bin", true),
        ("POST", "http://test.local/events/7", false),
    ] {
        let request = ReplayRequest::from_owned(
            json!({"method":method, "uri":uri, "timestamp":Utc::now()}),
            Path::new("request.json"),
        )?;
        let id = Uuid::new_v4();
        let sent = Utc::now();
        let verification = || Verification {
            id,
            request: &request,
            request_headers: &request_headers,
            request_sent_at: sent,
            source: dir.path(),
            policy: &policy,
            assertions: &assertions,
        };
        let (source, target): (&[u8], &[u8]) = if payload {
            (&[8, 42], &[8, 128])
        } else {
            (br#"{"a":1,"b":2}"#, br#"{"a":3,"b":4}"#)
        };
        let mut wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            target.len()
        )
        .into_bytes();
        wire.extend_from_slice(target);
        let mut response = target_response(
            wire.into(),
            json!({
                "status":200, "headers":{"content-length":[source.len().to_string()]}
            }),
            1024,
        )
        .await;
        assert!(response.verify_headers(verification())?.is_empty());
        response.part(1, source).await?;
        response.end().await?;
        let result = response.verify(verification(), &mut ResponseReferences::default());
        if payload {
            let error = result.err().context("invalid Protobuf was accepted")?;
            let blocker = error.downcast::<ResponseBlocker>()?;
            blocker.validate()?;
            let evidence = serde_json::to_value(blocker)?;
            assert_eq!(evidence["differences"][0]["kind"], "body_decode_failed");
            assert_eq!(evidence["body_codec"], "protobuf");
        } else {
            let values = result?;
            assert_eq!(values.findings.len(), 2, "{method} {uri}");
            assert!(values.identities.is_empty());
        }
    }
    Ok(())
}
