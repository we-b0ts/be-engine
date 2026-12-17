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
