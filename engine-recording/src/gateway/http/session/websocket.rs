//! Capture application messages on a primary WebSocket in global Session order.
use super::Exchange;
use anyhow::{Result, bail};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use hyper::upgrade::OnUpgrade;
use tokio_tungstenite::tungstenite::{Message, protocol::Role};
use traffic_protocol_http::session_websocket::{self as ws, Sender};

pub(super) fn start(mut exchange: Exchange, client: OnUpgrade, source: OnUpgrade) {
    let state = exchange.state.clone();
    // Hyper releases its HTTP connection guard as soon as it hands off the
    // stream. Retain a separate guard through shutdown of both upgraded hops.
    let Some(guard) = state.inner.session_ingress.connect() else {
        return;
    };
    tokio::spawn(async move {
        let _guard = guard;
        tokio::select! {
            biased;
            _ = state.inner.session_ingress.wait_for_disconnect() => {},
            result = forward(&mut exchange, client, source) => {
                if let Err(error) = result && !state.inner.session_ingress.disconnected() {
                    state.fail_session_recording(error);
                }
            }
        }
    });
}

async fn forward(exchange: &mut Exchange, client: OnUpgrade, source: OnUpgrade) -> Result<()> {
    let limit = exchange.state.config().recording.max_body_bytes;
    let (client, source) = tokio::join!(client, source);
    let Ok(client) = client else {
        return exchange.cancel("client_cancelled");
    };
    let mut client = ws::open(client, Role::Server, limit).await;
    let mut source = ws::open(source?, Role::Client, limit).await;
    let mut client_closed = false;
    loop {
        let (sender, message) = tokio::select! {
            message = client.next(), if !client_closed => (Sender::Client, message),
            message = source.next() => (Sender::Server, message),
        };
        let (from, to, reset, destination_reset) = match sender {
            Sender::Client => (
                &mut client,
                &mut source,
                "client_cancelled",
                "source_response_reset",
            ),
            Sender::Server => (
                &mut source,
                &mut client,
                "source_response_reset",
                "client_cancelled",
            ),
        };
        let message = match message {
            Some(Ok(message)) => message,
            Some(Err(error)) if !ws::disconnected(&error) => {
                bail!("invalid or oversized Session WebSocket message from {sender:?}")
            }
            _ => return exchange.cancel(reset),
        };
        match message {
            Message::Ping(_) => {
                if from.flush().await.is_err() {
                    return exchange.cancel(reset);
                }
                continue;
            }
            Message::Pong(_) => continue,
            _ => {}
        }
        // Record before delivery so dependencies caused by this message have
        // a strictly later sequence. Mask randomness never enters evidence.
        let data = ws::encode(sender, &message)?;
        exchange.frame(&hyper::body::Frame::data(Bytes::from(data)))?;
        let close = message.is_close();
        if !client_closed && to.send(message).await.is_err() {
            return exchange.cancel(destination_reset);
        }
        if close {
            // Tungstenite queues the local close reply. A client close also
            // needs the Source's actual close response on the timeline.
            let _ = from.flush().await;
            if sender == Sender::Server {
                return exchange.end();
            }
            client_closed = true;
        }
    }
}
