use super::*;
use crate::replay::test_support::{http_process_observation, with_http_process_metadata};

fn http(response: &[u8]) -> (Value, ProtocolRef, EventKind) {
    let id = Uuid::new_v4();
    (
        json!({
            "id":id, "event_type":"http_exchange", "scheme":"http",
            "authority":"api.test:80", "method":"POST", "uri":"/items",
            "observation":http_process_observation(),
            "request_headers":{"host":["api.test"]},"request_body":capture_json(b""),
            "response_status":200, "response_headers":{}, "response_body":capture_json(response),
        }),
        ProtocolRef::exchange("http", id),
        EventKind::Request,
    )
}

async fn call_http(fixture: &Fixture, expected: &[u8]) -> Result<()> {
    let (mut client, serving) = fixture
        .connect_target(ReplayTarget {
            host: "api.test".into(),
            port: 80,
            fake_ip: "198.18.0.1".parse()?,
            protocol: ReplayProtocol::new(traffic_protocol::ProtocolId::new("http")),
        })
        .await?;
    client
        .write_all(
            with_http_process_metadata(
                "POST /items HTTP/1.1\r\nHost: api.test\r\nContent-Length: 0\r\n\r\n",
            )
            .as_bytes(),
        )
        .await?;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut response)).await??;
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with(expected));
    serving.await??;
    Ok(())
}

#[tokio::test]
async fn stalled_http_dependency_returns_its_own_reply_after_a_matching_request() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture
        .install_responses(
            vec![
                http(b"first"),
                exchange(
                    Uuid::new_v4(),
                    "PUBLISH",
                    &["events", "rpc"],
                    b":0\r\n",
                    "integer",
                ),
                http(b"second"),
            ],
            None,
            |record| record["event_type"] == "http_exchange",
            |events| events,
        )
        .await?;

    call_http(&fixture, b"first").await?;
    call_http(&fixture, b"second").await?;
    assert_eq!(fixture.timeline.expected().unwrap().sequence, 6);

    let (mut redis, serving) = fixture.connect().await?;
    request(&mut redis, &["PUBLISH", "events", "rpc"], b":0\r\n").await;
    drop(redis);
    serving.await??;
    assert!(fixture.timeline.complete());
    Ok(())
}
