//! RFC 6455 messages on a Session HTTP exchange after HTTP 101.
//!
//! Parts retain the mask bit (sender) and opcode from the wire, followed by
//! the unmasked message payload. Fragmentation, mask keys and transport
//! keepalives are hop-local and do not enter the application timeline.
use anyhow::{Context, Result, bail, ensure};
use hyper::{HeaderMap, header, upgrade::Upgraded};
use hyper_util::rt::TokioIo;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Error, Message,
        error::ProtocolError,
        handshake::derive_accept_key,
        protocol::{CloseFrame, Role, WebSocketConfig, frame::coding::CloseCode},
    },
};

pub type Socket = WebSocketStream<TokioIo<Upgraded>>;

pub(crate) fn message_config(limit: usize) -> WebSocketConfig {
    let limit = limit.min(crate::limits::MAX_BODY_BYTES);
    WebSocketConfig::default()
        .max_frame_size(Some(limit))
        .max_message_size(Some(limit))
}

pub async fn open(stream: Upgraded, role: Role, limit: usize) -> Socket {
    WebSocketStream::from_raw_socket(TokioIo::new(stream), role, Some(message_config(limit))).await
}

pub fn is_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"))
        && headers.get_all(header::CONNECTION).iter().any(|value| {
            value
                .as_bytes()
                .split(|b| *b == b',')
                .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
        })
}

/// Reconstruct hop headers only when the original request was an upgrade.
/// The proxy terminates both hops without negotiating compression.
pub fn set_upgrade(headers: &mut HeaderMap) {
    headers.remove(header::TE);
    headers.remove(header::CONTENT_LENGTH);
    headers.remove(header::TRANSFER_ENCODING);
    headers.remove(header::SEC_WEBSOCKET_EXTENSIONS);
    headers.insert(
        header::CONNECTION,
        header::HeaderValue::from_static("Upgrade"),
    );
    headers.insert(
        header::UPGRADE,
        header::HeaderValue::from_static("websocket"),
    );
}

pub fn check_handshake(key: &[u8], headers: &HeaderMap) -> Result<()> {
    ensure!(is_upgrade(headers), "invalid WebSocket upgrade response");
    ensure!(
        !headers.contains_key(header::SEC_WEBSOCKET_EXTENSIONS),
        "unsupported WebSocket extension"
    );
    ensure!(
        headers.get_all(header::SEC_WEBSOCKET_ACCEPT).iter().count() == 1
            && headers[header::SEC_WEBSOCKET_ACCEPT].as_bytes()
                == derive_accept_key(key).as_bytes(),
        "WebSocket accept challenge differs"
    );
    Ok(())
}

pub fn disconnected(error: &Error) -> bool {
    matches!(
        error,
        Error::ConnectionClosed
            | Error::Io(_)
            | Error::Protocol(ProtocolError::ResetWithoutClosingHandshake)
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    Client,
    Server,
}

const CLIENT: u8 = 0x80;
const TEXT: u8 = 1;
const BINARY: u8 = 2;
const CLOSE: u8 = 8;

pub fn encode(sender: Sender, message: &Message) -> Result<Vec<u8>> {
    let mask = if sender == Sender::Client { CLIENT } else { 0 };
    let mut data = Vec::with_capacity(message.len() + 3);
    match message {
        Message::Text(text) => {
            data.push(mask | TEXT);
            data.extend_from_slice(text.as_bytes());
        }
        Message::Binary(bytes) => {
            data.push(mask | BINARY);
            data.extend_from_slice(bytes);
        }
        Message::Close(close) => {
            data.push(mask | CLOSE);
            if let Some(close) = close {
                data.extend_from_slice(&u16::from(close.code).to_be_bytes());
                data.extend_from_slice(close.reason.as_bytes());
            }
        }
        _ => bail!("unexpected WebSocket transport frame in Session evidence"),
    }
    Ok(data)
}

pub(crate) fn sender(tag: u8) -> Sender {
    if tag & CLIENT == 0 {
        Sender::Server
    } else {
        Sender::Client
    }
}

pub fn decode(part: &[u8]) -> Result<(Sender, Message)> {
    let (&tag, body) = part.split_first().context("empty WebSocket part")?;
    let sender = sender(tag);
    let message = match tag & !CLIENT {
        TEXT => Message::text(std::str::from_utf8(body)?),
        BINARY => Message::binary(body.to_vec()),
        CLOSE if body.is_empty() => Message::Close(None),
        CLOSE if (2..=125).contains(&body.len()) => {
            let code = CloseCode::from(u16::from_be_bytes([body[0], body[1]]));
            ensure!(code.is_allowed(), "invalid WebSocket close code");
            Message::Close(Some(CloseFrame {
                code,
                reason: std::str::from_utf8(&body[2..])?.into(),
            }))
        }
        _ => bail!("invalid WebSocket message opcode or close length"),
    };
    Ok((sender, message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_and_extension_validation() {
        let mut headers = HeaderMap::new();
        set_upgrade(&mut headers);
        let key = b"dGhlIHNhbXBsZSBub25jZQ==";
        assert!(check_handshake(key, &headers).is_err());
        headers.insert(
            header::SEC_WEBSOCKET_ACCEPT,
            derive_accept_key(key).parse().unwrap(),
        );
        check_handshake(key, &headers).unwrap();
        assert!(check_handshake(b"other", &headers).is_err());
        headers.insert(
            header::SEC_WEBSOCKET_EXTENSIONS,
            "permessage-deflate".parse().unwrap(),
        );
        assert!(check_handshake(key, &headers).is_err());
    }

    #[test]
    fn message_parts_keep_direction_type_and_close_reason() {
        for sender in [Sender::Client, Sender::Server] {
            for message in [
                Message::text("中文"),
                Message::binary(vec![0, 255, 11]),
                Message::binary(vec![]),
                Message::Close(None),
                Message::Close(Some(CloseFrame {
                    code: CloseCode::Library(4003),
                    reason: "not allowed".into(),
                })),
            ] {
                assert_eq!(
                    decode(&encode(sender, &message).unwrap()).unwrap(),
                    (sender, message)
                );
            }
        }
        for malformed in [
            &[][..],
            &[0x81, 255],
            &[0x88, 1],
            &[8, 3, 237],
            &[9],
            &[0xc2],
        ] {
            assert!(decode(malformed).is_err());
        }
    }
}

#[test]
fn frame_and_reassembled_message_stay_bounded() {
    for (configured, expected) in [(512 << 20, 64 << 20), (4096, 4096)] {
        let config = message_config(configured);
        assert_eq!(config.max_frame_size, Some(expected));
        assert_eq!(config.max_message_size, Some(expected));
    }
}
