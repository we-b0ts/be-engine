use super::*;
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::{
    Message,
    protocol::{CloseFrame, frame::coding::CloseCode},
};
use traffic_protocol_http::session_websocket::{Sender, encode};

#[tokio::test]
async fn replay_websocket_checks_target_output_and_injects_input_at_its_part() -> Result<()> {
    check(false, false).await?;
    check(true, false).await?;
    check(false, true).await
}

async fn check(wrong_payload: bool, wrong_close: bool) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut config = crate::test_session::config(dir.path());
    config.target_http_origin = format!("http://{}", listener.local_addr()?);
    std::fs::write(&config.replay_policy, "format: traffic-policy/v3\n")?;
    let dispatch =
        PrimaryDispatch::freeze(dir.path(), "recording", &dir.path().join("report.json"))?;
    let mut http = Http::new(&config, dir.path(), dir.path(), dispatch)?;
    let control = SessionControl::new(dir.path().join("unused"));
    let id = Uuid::new_v4();
    let request = json!({
        "method": "GET", "uri": "/vnc-proxy/sessions/test", "timestamp": Utc::now(),
        "_session_websocket":true,
        "headers": {"upgrade":["websocket"],"connection":["Upgrade"],
            "sec-websocket-key":["dGhlIHNhbXBsZSBub25jZQ=="],"sec-websocket-version":["13"]},
        "body":{"encoding":"utf8","data":"","truncated":false}
    });
    let target = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        let mut socket = tokio_tungstenite::accept_async(stream).await?;
        socket.send(Message::binary(vec![255, 0, 23])).await?;
        if !wrong_payload {
            socket
                .send(Message::Ping(Bytes::from_static(b"ping")))
                .await?;
            assert_eq!(socket.next().await.unwrap()?, Message::binary(vec![0, 7]));
            socket.send(Message::text("connected")).await?;
            let _ = socket
                .close(Some(CloseFrame {
                    code: CloseCode::Library(4003),
                    reason: "expired".into(),
                }))
                .await;
        }
        Ok::<(), anyhow::Error>(())
    });
    let prepared = http.prepare(&request, id, 42, &control).await?;
    http.start(id, request, prepared, 42, &control)?;
    http.headers(id,json!({"status":101,"headers":{"upgrade":["websocket"],"connection":["Upgrade"],"sec-websocket-accept":["s3pPLMBiTxaQ9kYGzzhZRbK+xOo="]}})).await?;
    let expected = Message::binary(vec![255, 0, if wrong_payload { 24 } else { 23 }]);
    let first = http.part(id, 1, &encode(Sender::Server, &expected)?).await;
    if wrong_payload {
        assert!(first.unwrap_err().to_string().contains("part 1"));
    } else {
        first?;
        http.part(
            id,
            2,
            &encode(Sender::Client, &Message::binary(vec![0, 7]))?,
        )
        .await?;
        http.part(id, 3, &encode(Sender::Server, &Message::text("connected"))?)
            .await?;
        let close = Message::Close(Some(CloseFrame {
            code: CloseCode::Library(if wrong_close { 4004 } else { 4003 }),
            reason: "expired".into(),
        }));
        let result = http.part(id, 4, &encode(Sender::Server, &close)?).await;
        if wrong_close {
            assert!(result.unwrap_err().to_string().contains("part 4"));
        } else {
            result?;
            http.end(id).await?;
            assert!(http.is_empty());
        }
    }
    target.await??;
    Ok(())
}
