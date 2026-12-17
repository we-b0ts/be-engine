//! Real external relay and inner HTTP gateway, including the shutdown path.
use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::{SinkExt as _, StreamExt as _};
use tokio_tungstenite::tungstenite::{
    Message,
    client::IntoClientRequest,
    handshake::server::{
        Callback, ErrorResponse, Request as UpgradeRequest, Response as UpgradeResponse,
    },
};
use traffic_protocol_http::session_websocket::{Sender, decode};

const PATH: &str = "/vnc-proxy/sessions/test?ticket=local";

struct CheckHandshake;

impl Callback for CheckHandshake {
    fn on_request(
        self,
        request: &UpgradeRequest,
        response: UpgradeResponse,
    ) -> Result<UpgradeResponse, ErrorResponse> {
        assert!(
            request
                .headers()
                .contains_key(traffic_model::observation::CASE_ID_HEADER)
        );
        for name in [
            "content-length",
            "transfer-encoding",
            "sec-websocket-extensions",
            "x-traffic-e2e-session-upgrade",
        ] {
            assert!(!request.headers().contains_key(name));
        }
        assert_eq!(request.uri().to_string(), PATH);
        Ok(response)
    }
}

#[tokio::test]
async fn primary_websocket_preserves_messages_and_admission_until_close() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    for end in [End::Client, End::Source, End::Shutdown] {
        tokio::time::timeout(Duration::from_secs(5), capture(end))
            .await
            .unwrap();
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum End {
    Client,
    Source,
    Shutdown,
}

async fn capture(end: End) {
    let shutdown = end == End::Shutdown;
    let temp = tempfile::tempdir().unwrap();
    let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut config = crate::AppConfig::default();
    config.recording.session_events = true;
    config.recording.output_dir = temp.path().join("recordings");
    config.recording.encrypt_request_headers.clear();
    config.dns_mock.registry_path = temp.path().join("fake-dns.json");
    config.tls.ca_cert_path = temp.path().join("ca.pem");
    config.tls.ca_key_path = temp.path().join("ca-key.pem");
    config.http_gateway.ready.enabled = false;
    config.http_gateway.matched_upstream = format!("http://{}", source.local_addr().unwrap());
    config.http_gateway.rules.clear();
    config.http_gateway.exclude_rules.clear();
    let state = crate::AppState::new(config).await.unwrap();
    let relay: proxy::Relay<RedisService> = proxy::Relay::new(
        None,
        format!("http://{}", gateway.local_addr().unwrap())
            .parse()
            .unwrap(),
        None,
        Duration::from_secs(2),
        1024,
    )
    .with_session_events(state.clone(), std::num::NonZeroU32::MIN);
    state.session_event(SessionEvent::SourceStart).unwrap();
    state.session_event(SessionEvent::Ready).unwrap();
    let (stop, stopping) = watch::channel(false);
    let adapter = tokio::spawn(proxy::serve(listener, relay.clone(), stopping));
    let gateway = tokio::spawn(crate::gateway::http::run_with_listener(
        state.clone(),
        gateway,
    ));
    let source = tokio::spawn(async move {
        let (socket, _) = source.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_hdr_async(socket, CheckHandshake)
            .await
            .unwrap();
        ws.send(Message::binary(vec![0, 255, 0])).await.unwrap();
        assert_eq!(ws.next().await.unwrap().unwrap(), Message::binary(vec![42]));
        ws.send(Message::text("done")).await.unwrap();
        if shutdown {
            assert!(!matches!(ws.next().await, Some(Ok(_))));
        } else if end == End::Source {
            ws.send(Message::Close(None)).await.unwrap();
            assert_eq!(ws.next().await.unwrap().unwrap(), Message::Close(None));
        } else {
            assert_eq!(ws.next().await.unwrap().unwrap(), Message::Close(None));
            ws.flush().await.unwrap();
        }
    });
    relay.open();
    let mut upgrade = format!("ws://{address}{PATH}")
        .into_client_request()
        .unwrap();
    upgrade.headers_mut().insert(
        "sec-websocket-extensions",
        "permessage-deflate".parse().unwrap(),
    );
    let (mut client, _) = tokio_tungstenite::connect_async(upgrade).await.unwrap();
    assert_eq!(
        client.next().await.unwrap().unwrap(),
        Message::binary(vec![0, 255, 0])
    );
    assert_eq!(
        send(address, "/busy").await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    client
        .send(Message::Ping(Bytes::from_static(b"test")))
        .await
        .unwrap();
    assert_eq!(
        client.next().await.unwrap().unwrap(),
        Message::Pong(Bytes::from_static(b"test"))
    );
    client.send(Message::binary(vec![42])).await.unwrap();
    assert_eq!(client.next().await.unwrap().unwrap(), Message::text("done"));
    if !shutdown {
        if end == End::Client {
            client.send(Message::Close(None)).await.unwrap();
        }
        assert_eq!(client.next().await.unwrap().unwrap(), Message::Close(None));
        drop(client);
        source.await.unwrap();
        relay.drain().await;
    } else {
        relay.close();
        super::super::super::shutdown::drain_session(&state, &relay, Duration::from_millis(10))
            .await
            .unwrap();
        source.await.unwrap();
    }
    stop.send_replace(true);
    adapter.await.unwrap().unwrap();
    gateway.abort();
    state.session_event(SessionEvent::Stop).unwrap();
    state
        .session_event(SessionEvent::SourceExit {
            status: Some(0),
            forced_by_recorder: false,
        })
        .unwrap();
    state.recorder().finish_run().await.unwrap();
    let rows: Vec<_> = traffic_recording_store::session::read(&state.recorder().run_dir)
        .unwrap()
        .into_iter()
        .map(|row| row.event)
        .collect();
    let (idx, id) = request(&rows, PATH);
    assert!(
        matches!(&rows[idx], SessionEvent::PrimaryRequest{request,..} if request["_session_websocket"]==true)
    );
    assert!(
        matches!(&rows[idx+1],SessionEvent::PrimaryResponseHeaders{response,..} if response["status"]==101)
    );
    let mut messages = vec![
        (Sender::Server, Message::binary(vec![0, 255, 0])),
        (Sender::Client, Message::binary(vec![42])),
        (Sender::Server, Message::text("done")),
    ];
    if !shutdown {
        if end == End::Client {
            messages.push((Sender::Client, Message::Close(None)));
        }
        messages.push((Sender::Server, Message::Close(None)));
    }
    for (index, expected) in messages.iter().enumerate() {
        let SessionEvent::PrimaryResponsePart {
            exchange,
            part,
            data_base64,
        } = &rows[idx + 2 + index]
        else {
            panic!("missing WebSocket part")
        };
        assert_eq!(*exchange, id);
        assert_eq!(*part, index as u64 + 1);
        assert_eq!(
            &decode(&STANDARD.decode(data_base64).unwrap()).unwrap(),
            expected
        );
    }
    let end = &rows[idx + 2 + messages.len()];
    if shutdown {
        assert!(
            matches!(end,SessionEvent::PrimaryCancel{exchange,reason} if *exchange==id && reason==ENGINE_SHUTDOWN_CANCEL_REASON)
        );
    } else {
        assert!(matches!(end,SessionEvent::PrimaryResponseEnd{exchange} if *exchange==id));
    }
}

#[tokio::test]
async fn dependency_websocket_records_a_single_owned_bidirectional_stream() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    for shutdown in [false, true] {
        tokio::time::timeout(Duration::from_secs(5), capture_dependency(shutdown))
            .await
            .unwrap();
    }
}

async fn capture_dependency(shutdown: bool) {
    let temp = tempfile::tempdir().unwrap();
    let mut config = crate::AppConfig::default();
    config.recording.session_events = true;
    // Every message fits, but the complete duplex transcript exceeds this limit.
    config.recording.max_body_bytes = 4;
    config.recording.output_dir = temp.path().join("recordings");
    config.recording.encrypt_request_headers.clear();
    config.dns_mock.registry_path = temp.path().join("fake-dns.json");
    config.tls.ca_cert_path = temp.path().join("ca.pem");
    config.tls.ca_key_path = temp.path().join("ca-key.pem");
    let state = crate::AppState::new(config).await.unwrap();
    state.session_event(SessionEvent::SourceStart).unwrap();
    state.session_event(SessionEvent::Ready).unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = upstream.local_addr().unwrap();
    let upstream = tokio::spawn(async move {
        let (mut socket, _) = upstream.accept().await.unwrap();
        let request = read_request(&mut socket).await;
        assert!(request.starts_with("GET /device "));
        assert!(!request.contains(traffic_protocol_http::observation::REQUEST_META_HEADER));
        assert!(!request.contains("sec-websocket-extensions"));
        let key = request
            .lines()
            .find_map(|line| line.strip_prefix("sec-websocket-key: "))
            .unwrap();
        let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
        socket.write_all(format!("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes()).await.unwrap();
        let mut socket = tokio_tungstenite::WebSocketStream::from_raw_socket(
            socket,
            tokio_tungstenite::tungstenite::protocol::Role::Server,
            None,
        )
        .await;
        socket.send(Message::binary(vec![255, 0])).await.unwrap();
        if shutdown {
            assert!(!matches!(socket.next().await, Some(Ok(_))));
            return;
        }
        assert_eq!(socket.next().await.unwrap().unwrap(), Message::text("x"));
        assert_eq!(socket.next().await.unwrap().unwrap(), Message::Close(None));
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let proxy = tokio::spawn(crate::proxy::http::run_with_listener(
        state.clone(),
        listener,
    ));
    let mut req = format!("ws://{authority}/device")
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        "sec-websocket-extensions",
        "permessage-deflate".parse().unwrap(),
    );
    let id = uuid::Uuid::new_v4();
    req.headers_mut().insert(
        traffic_protocol_http::observation::REQUEST_META_HEADER,
        format!("- {id} {}", uuid::Uuid::new_v4()).parse().unwrap(),
    );
    let (mut socket, _) = tokio_tungstenite::client_async(req, client).await.unwrap();
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        Message::binary(vec![255, 0])
    );
    if !shutdown {
        socket.send(Message::text("x")).await.unwrap();
        socket.send(Message::Close(None)).await.unwrap();
        assert_eq!(socket.next().await.unwrap().unwrap(), Message::Close(None));
    }
    let exit = std::time::Instant::now();
    state.session_event(SessionEvent::Stop).unwrap();
    state
        .session_event(SessionEvent::SourceExit {
            status: Some(0),
            forced_by_recorder: false,
        })
        .unwrap();
    state.begin_case_quiescing();
    if shutdown {
        super::super::super::reset_dependencies_after_source_exit(&state, Some(exit));
    }
    upstream.await.unwrap();
    assert!(state.close_dependency_capture().await);
    state.recorder().finish_run().await.unwrap();
    let dir = &state.recorder().run_dir;
    let mut records = RecordStream::open(&recording::dependency_path(dir)).unwrap();
    let (_, row) = records.next().unwrap().unwrap();
    let record: serde_json::Value = serde_json::from_slice(row).unwrap();
    assert!(records.next().unwrap().is_none());
    assert_eq!(record["observation"]["task_id"], id.to_string());
    assert_eq!(record["response_status"], 101);
    assert_eq!(
        record["response_body"]["data"],
        if shutdown {
            STANDARD.encode([2, 255, 0])
        } else {
            STANDARD.encode([2, 255, 0, 0x81, b'x', 0x88])
        }
    );
    assert_eq!(
        record["response_stream"]["chunks"]
            .as_array()
            .unwrap()
            .len(),
        if shutdown { 1 } else { 3 }
    );
    if shutdown {
        assert_eq!(record["response_stream"]["stopped_at_source_exit"], true);
    }
    assert!(recording::manifest(dir).unwrap().1.capture_complete);
    proxy.abort();
}
