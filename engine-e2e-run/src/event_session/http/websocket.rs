//! Drive client messages at their recorded sequence and check Target messages.
use anyhow::{Context, Result, bail, ensure};
use futures_util::{SinkExt, StreamExt};
use hyper::{Response, body::Incoming, header};
use serde_json::Value;
use tokio_tungstenite::tungstenite::{Message, protocol::Role};
use traffic_protocol_http::session_websocket::{self as ws, Sender};

use super::response::Headers;

pub(super) struct ReplaySocket {
    stream: ws::Socket,
    client_closed: bool,
    server_closed: bool,
    limit: usize,
}

impl ReplaySocket {
    pub(super) async fn open(
        request: &Headers,
        expected: &Value,
        target: &mut Response<Incoming>,
        limit: usize,
    ) -> Result<Box<Self>> {
        let key = request
            .get(header::SEC_WEBSOCKET_KEY.as_str())
            .and_then(|values| values.first())
            .context("missing WebSocket challenge")?;
        ws::check_handshake(key.as_bytes(), target.headers())?;
        let protocol = header::SEC_WEBSOCKET_PROTOCOL.as_str();
        let expected_protocol = expected["headers"][protocol].as_array();
        let actual_protocol = target.headers().get_all(protocol);
        ensure!(
            expected_protocol
                .into_iter()
                .flatten()
                .map(|v| v.as_str())
                .eq(actual_protocol.iter().map(|v| v.to_str().ok())),
            "Target WebSocket subprotocol differs"
        );
        let upgraded = hyper::upgrade::on(target)
            .await
            .context("Target WebSocket upgrade failed")?;
        Ok(Box::new(Self {
            stream: ws::open(upgraded, Role::Client, limit).await,
            client_closed: false,
            server_closed: false,
            limit,
        }))
    }

    pub(super) async fn part(&mut self, part: u64, data: &[u8]) -> Result<()> {
        ensure!(
            !self.server_closed,
            "WebSocket message follows server close"
        );
        ensure!(
            data.len().saturating_sub(1) <= self.limit,
            "WebSocket message exceeds capture limit"
        );
        let (sender, expected) = ws::decode(data)?;
        match sender {
            Sender::Client => {
                ensure!(!self.client_closed, "WebSocket input follows client close");
                self.client_closed = expected.is_close();
                self.stream.send(expected).await.map_err(|_| {
                    anyhow::anyhow!("could not send WebSocket input at part {part}")
                })?;
            }
            Sender::Server => {
                let actual = self
                    .receive()
                    .await?
                    .with_context(|| format!("Target disconnected before WebSocket part {part}"))?;
                ensure!(
                    actual == expected,
                    "Target WebSocket message differs at part {part} (expected {}, observed {})",
                    shape(&expected),
                    shape(&actual)
                );
                self.server_closed = actual.is_close();
            }
        }
        Ok(())
    }

    async fn receive(&mut self) -> Result<Option<Message>> {
        loop {
            match self.stream.next().await {
                Some(Ok(Message::Ping(_))) => self.stream.flush().await?,
                Some(Ok(Message::Pong(_))) => {}
                Some(Ok(message)) => {
                    if message.is_close() {
                        let _ = self.stream.flush().await;
                    }
                    return Ok(Some(message));
                }
                Some(Err(error)) if !ws::disconnected(&error) => {
                    bail!("invalid or oversized Target WebSocket message")
                }
                _ => return Ok(None),
            }
        }
    }

    pub(super) fn end(&self) -> Result<()> {
        ensure!(
            self.server_closed,
            "WebSocket response ended before recorded close"
        );
        Ok(())
    }

    pub(super) async fn expect_reset(&mut self) -> Result<()> {
        ensure!(
            self.receive().await?.is_none(),
            "Target did not reset the WebSocket as recorded"
        );
        Ok(())
    }
}

// Avoid printing tickets, display contents, or application close reasons.
fn shape(message: &Message) -> String {
    match message {
        Message::Text(_) => format!("text, {} bytes", message.len()),
        Message::Binary(_) => format!("binary, {} bytes", message.len()),
        Message::Close(None) => "close without code".into(),
        Message::Close(Some(frame)) => format!(
            "close {}, {} reason bytes",
            u16::from(frame.code),
            frame.reason.len()
        ),
        _ => "control frame".into(),
    }
}
