use super::*;
use futures_util::{SinkExt, StreamExt};
use std::time::Duration;
use tokio::io::AsyncBufReadExt;
use tokio_tungstenite::tungstenite::{Message, protocol::Role};

fn event() -> Value {
    use base64::Engine as _;
    let mut event = websocket_event(101);
    event["observation"] = stopped_sse_event()["observation"].clone();
    event["response_headers"] = serde_json::json!({
        "Connection":["Upgrade"],"Upgrade":["websocket"],
        "Sec-WebSocket-Accept":["s3pPLMBiTxaQ9kYGzzhZRbK+xOo="],"Sec-WebSocket-Protocol":["chat"]
    });
    event["response_body"] = serde_json::json!({"encoding":"base64","truncated":false,"data":base64::engine::general_purpose::STANDARD.encode([2,255,0,0x81,b'x',0x88])});
    event["response_stream"] = serde_json::json!({
        "version":2,"headers_ms":1,"chunks":[
          {"start":0,"end":3,"at_ms":2},{"start":3,"end":5,"at_ms":3},{"start":5,"end":6,"at_ms":4}
        ],"end_ms":5,"complete":true
    });
    event
}

#[test]
fn malformed_upgrade_evidence_is_rejected() {
    let mut bad_key = event();
    bad_key["response_headers"]["Sec-WebSocket-Accept"][0] = "incorrect".into();
    let mut bad_boundary = event();
    bad_boundary["response_stream"]["chunks"][2]["end"] = 5.into();
    for invalid in [bad_key, bad_boundary] {
        assert!(
            Native
                .recorded_session_exchange(&invalid, &Secrets)
                .is_err()
        );
    }
}

#[tokio::test]
async fn dependency_websocket_validates_target_input_before_advancing() {
    for input in [
        Message::text("x"),
        Message::text("y"),
        Message::binary(vec![b'x']),
    ] {
        tokio::time::timeout(Duration::from_secs(3), exchange(input))
            .await
            .unwrap();
    }
}

async fn exchange(input: Message) {
    use EventKind::{
        Request, ResponseEnd, ResponseEndStarted, ResponseHeaders, ResponseHeadersStarted,
        ResponsePart, ResponsePartStarted, SessionSourceStart,
    };
    let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
    runtime
        .push_stream(
            [
                SessionSourceStart,
                Request,
                ResponseHeadersStarted,
                ResponseHeaders,
                ResponsePartStarted,
                ResponsePart,
                ResponsePartStarted,
                ResponsePart,
                ResponsePartStarted,
                ResponsePart,
                ResponseEndStarted,
                ResponseEnd,
            ]
            .into_iter()
            .enumerate()
            .map(|(i, kind)| {
                let sequence = i as u64 + 1;
                StreamEvent {
                    source: SourceEvent {
                        sequence,
                        dependency_sequence: if i == 0 { 0 } else { 2 },
                        offset_micros: sequence,
                        kind,
                    },
                    receipt_start: (i >= 3 && i % 2 == 1).then_some(sequence - 1),
                }
            })
            .collect(),
            true,
        )
        .unwrap();
    runtime.commit_driver(1).unwrap();
    let host = Arc::new(RecordedHost::with_session(&event(), Some(runtime)));
    let (client, server) = tokio::io::duplex(4096);
    let task = tokio::spawn(
        Native
            .server_session(info())
            .unwrap()
            .run(Box::new(server), host),
    );
    let mut client = tokio::io::BufReader::new(client);
    let request=WEBSOCKET_REQUEST.replace("\r\n\r\n","\r\nx-traffic-e2e-request-meta: - 1e475a20-fa43-40b8-8c00-d42039054322 2c528a04-4f04-402e-872c-e60a9868ca6b\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if client.read_line(&mut head).await.unwrap() == 0 {
            panic!("{:?}", task.await);
        }
    }
    let accept =
        tokio_tungstenite::tungstenite::handshake::derive_accept_key(b"MDEyMzQ1Njc4OWFiY2RlZg==");
    assert!(head.contains(&format!("sec-websocket-accept: {accept}\r\n")));
    assert!(head.contains("sec-websocket-protocol: chat"));
    let mut socket =
        tokio_tungstenite::WebSocketStream::from_raw_socket(client, Role::Client, None).await;
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        Message::binary(vec![255, 0])
    );
    let valid = input == Message::text("x");
    socket.send(input).await.unwrap();
    if valid {
        socket.send(Message::Close(None)).await.unwrap();
        assert_eq!(socket.next().await.unwrap().unwrap(), Message::Close(None));
        task.await.unwrap().unwrap();
    } else {
        let err = task.await.unwrap().unwrap_err();
        assert!(format!("{err:#}").contains("differs at part 2"), "{err:#}");
    }
}

#[tokio::test]
async fn idle_dependency_answers_ping_while_waiting_for_source_output() {
    use traffic_protocol::connection::{NativeFuture, OutputIo, ResponseDelivery, ResponseFramer};
    struct Idle(tokio::sync::oneshot::Receiver<()>);
    impl ResponseDelivery for Idle {
        fn write<'a>(
            self: Box<Self>,
            io: &'a mut dyn OutputIo,
            _: &'a mut dyn ResponseFramer,
        ) -> NativeFuture<'a, ()> {
            Box::pin(async move {
                io.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
                    .await?;
                io.flush().await?;
                self.0.await?;
                Ok(())
            })
        }
    }
    let (client, server) = tokio::io::duplex(4096);
    let (release, wait) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(super::super::websocket::deliver(
        "nonce".to_owned(),
        Box::new(server),
        Box::new(Idle(wait)),
    ));
    let mut client = tokio::io::BufReader::new(client);
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert_ne!(client.read_line(&mut head).await.unwrap(), 0);
    }
    let mut socket =
        tokio_tungstenite::WebSocketStream::from_raw_socket(client, Role::Client, None).await;
    for value in [1u8, 2] {
        socket
            .send(Message::Ping(vec![value].into()))
            .await
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(1), socket.next())
            .await
            .unwrap();
        assert_eq!(reply.unwrap().unwrap(), Message::Pong(vec![value].into()));
    }
    release.send(()).unwrap();
    task.await.unwrap().unwrap();
}
