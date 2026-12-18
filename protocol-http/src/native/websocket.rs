//! Bind a successful recorded handshake to a fresh Target nonce. Each managed
//! Part advances only after sending a device message or checking Target input.
use super::*;
use crate::{
    session_websocket::{self as ws, Sender},
    stream::{ResponseChunk, ResponseStream},
};
use futures_util::{Sink, Stream};
use std::{
    collections::BTreeMap,
    io,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context as TaskContext, Poll, ready},
};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, handshake::derive_accept_key, protocol::Role},
};
use traffic_protocol::{
    connection::{ConnectionIo, ResponseDelivery, ResponseFramer},
    message::{ProjectedMessage, ProtocolMessage},
    output::{OutputBoundary, OutputChunk, OutputStream},
};

pub(super) struct Response {
    http: ResponseMessage,
    head: Bytes,
    chunks: Arc<[ResponseChunk]>,
    end: OutputBoundary,
}

impl Response {
    pub(super) fn new(key: &str, http: ResponseMessage, stream: ResponseStream) -> Result<Self> {
        ensure!(
            stream.version == 2 && stream.trailers.is_none(),
            "invalid WebSocket stream evidence"
        );
        let end = if stream.stopped_at_source_exit {
            ensure!(
                !stream.complete,
                "WebSocket close conflicts with session stop"
            );
            stream.validate_prefix(http.body.len())?;
            OutputBoundary::TargetStop
        } else {
            stream.validate(http.body.len())?;
            OutputBoundary::End
        };
        let mut closed = false;
        for part in &stream.chunks {
            ensure!(!closed, "WebSocket data after close");
            closed = ws::decode(&http.body[part.start..part.end])?.1.is_close();
        }
        ensure!(
            closed == stream.complete,
            "WebSocket close evidence missing or unexpected"
        );
        let mut headers = hyper::HeaderMap::new();
        for (name, values) in &http.headers {
            for value in values {
                headers.append(
                    hyper::header::HeaderName::from_bytes(name.as_bytes())?,
                    hyper::header::HeaderValue::from_str(value)?,
                );
            }
        }
        ws::check_handshake(key.as_bytes(), &headers)?;
        ws::set_upgrade(&mut headers);
        headers.remove(hyper::header::SEC_WEBSOCKET_ACCEPT);
        let mut head = b"HTTP/1.1 101 Switching Protocols\r\n".to_vec();
        for (name, value) in &headers {
            head.extend_from_slice(name.as_str().as_bytes());
            head.extend_from_slice(b": ");
            head.extend_from_slice(value.as_bytes());
            head.extend_from_slice(b"\r\n");
        }
        Ok(Self {
            http,
            head: head.into(),
            chunks: stream.chunks.into(),
            end,
        })
    }
}
impl ProtocolMessage for Response {
    fn project(&self) -> Result<ProjectedMessage> {
        self.http.project()
    }
    fn position_kind(&self) -> &'static str {
        self.http.position_kind()
    }
    fn document_slots(&self) -> Result<Option<Vec<String>>> {
        Ok(Some(vec![]))
    }
    fn locate(&self, selector: &Value) -> Result<Vec<String>> {
        self.http.locate(selector)
    }
    fn evidence(&self, query: &Value) -> Result<Value> {
        self.http.evidence(query)
    }
}
impl MessageEncoder for Response {
    fn encode(&self, _: &BTreeMap<String, Bytes>) -> Result<Bytes> {
        anyhow::bail!("WebSocket requires sequenced duplex delivery")
    }
    fn output(&self, values: &BTreeMap<String, Bytes>) -> Result<Box<dyn OutputStream>> {
        ensure!(
            values.get("/body") == Some(&self.http.body),
            "WebSocket response rewrites are unsupported"
        );
        Ok(Box::new(Plan {
            head: Some(self.head.clone()),
            body: self.http.body.clone(),
            chunks: self.chunks.clone(),
            part: 0,
            end: Some(self.end),
            binding: None,
        }))
    }
}

struct Plan {
    head: Option<Bytes>,
    body: Bytes,
    chunks: Arc<[ResponseChunk]>,
    part: usize,
    end: Option<OutputBoundary>,
    binding: Option<Binding>,
}
impl OutputStream for Plan {
    fn native_payload(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }
    fn part_count(&self) -> usize {
        self.chunks.len()
    }
    fn next(&mut self) -> Result<Option<OutputChunk>> {
        let binding = self
            .binding
            .as_ref()
            .context("WebSocket response requires an upgraded transport")?;
        let (bytes, boundary) = if let Some(head) = self.head.take() {
            let mut wire = head.to_vec();
            wire.extend_from_slice(
                format!("sec-websocket-accept: {}\r\n\r\n", binding.accept).as_bytes(),
            );
            (Bytes::from(wire), OutputBoundary::Headers)
        } else if let Some(part) = self.chunks.get(self.part) {
            self.part += 1;
            binding.upgraded.store(true, Ordering::Release);
            (self.body.slice(part.start..part.end), OutputBoundary::Part)
        } else if let Some(end) = self.end.take() {
            (Bytes::new(), end)
        } else {
            return Ok(None);
        };
        Ok(Some(OutputChunk {
            bytes,
            boundary,
            complete: true,
        }))
    }
}

#[derive(Clone)]
struct Binding {
    accept: String,
    upgraded: Arc<AtomicBool>,
}
impl ResponseFramer for Binding {
    fn prepare_output(
        &mut self,
        mut output: Box<dyn OutputStream>,
    ) -> Result<Box<dyn OutputStream>> {
        if let Some(plan) = output
            .native_payload()
            .and_then(|payload| payload.downcast_mut::<Plan>())
        {
            plan.binding = Some(self.clone());
        }
        Ok(output)
    }
}

pub(super) async fn deliver(
    key: String,
    io: Box<dyn ConnectionIo>,
    delivery: Box<dyn ResponseDelivery>,
) -> Result<()> {
    let mut binding = Binding {
        accept: derive_accept_key(key.as_bytes()),
        upgraded: Arc::default(),
    };
    let writer = Duplex {
        socket: WebSocketStream::from_raw_socket(
            io,
            Role::Server,
            Some(ws::message_config(crate::limits::MAX_BODY_BYTES)),
        )
        .await,
        upgraded: binding.upgraded.clone(),
        part: 0,
        buffered: None,
        headers_sent: false,
        wait_for_close: false,
        deadline: None,
    };
    let mut output = SharedWriter(Arc::new(std::sync::Mutex::new(writer)));
    let idle = output.0.clone();
    {
        let mut write = delivery.write(&mut output, &mut binding);
        std::future::poll_fn(|cx| {
            if let Poll::Ready(result) = write.as_mut().poll(cx) {
                return Poll::Ready(result);
            }
            // The recording can be idle for minutes between application frames.
            // Poll control traffic on the same waker as the delivery future.
            idle.lock().unwrap().poll_idle(cx)?;
            Poll::Pending
        })
        .await?;
    }
    let _ = output.shutdown().await;
    Ok(())
}

// The shared receipt loop writes each complete native part exactly once. A
// client part consumes a masked message and never echoes its recorded bytes.
struct SharedWriter(Arc<std::sync::Mutex<Duplex>>);

impl AsyncWrite for SharedWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0.lock().unwrap()).poll_write(cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.lock().unwrap()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.lock().unwrap()).poll_shutdown(cx)
    }
}

struct Duplex {
    buffered: Option<Message>,
    headers_sent: bool,
    socket: WebSocketStream<Box<dyn ConnectionIo>>,
    upgraded: Arc<AtomicBool>,
    part: usize,
    wait_for_close: bool,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl Duplex {
    fn poll_idle(&mut self, cx: &mut TaskContext<'_>) -> io::Result<()> {
        if !self.headers_sent || self.deadline.is_some() || self.buffered.is_some() {
            return Ok(());
        }
        // Tungstenite queues the automatic Pong and flushes it on the next read.
        // Hold at most one application frame until its recorded input boundary.
        loop {
            match Pin::new(&mut self.socket).poll_next(cx) {
                Poll::Ready(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
                Poll::Ready(Some(Ok(message))) => self.buffered = Some(message),
                Poll::Ready(Some(Err(error))) => return Err(io::Error::other(error)),
                Poll::Ready(None) | Poll::Pending => {}
            }
            return Ok(());
        }
    }

    fn poll_input(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<Message>> {
        if let Some(message) = self.buffered.take() {
            return Poll::Ready(Ok(message));
        }
        let deadline = self.deadline.get_or_insert_with(|| {
            Box::pin(tokio::time::sleep(std::time::Duration::from_secs(30)))
        });
        loop {
            if deadline.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "waiting for Target WebSocket input after {} parts",
                        self.part
                    ),
                )));
            }
            match ready!(Pin::new(&mut self.socket).poll_next(cx)) {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                Some(Ok(message)) => {
                    self.deadline = None;
                    return Poll::Ready(Ok(message));
                }
                _ => {
                    return Poll::Ready(Err(io::Error::other(format!(
                        "Target WebSocket input missing or malformed after {} parts",
                        self.part
                    ))));
                }
            }
        }
    }
}

impl AsyncWrite for Duplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.upgraded.load(Ordering::Acquire) {
            return Pin::new(self.socket.get_mut()).poll_write(cx, bytes);
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if ws::sender(bytes[0]) == Sender::Client {
            let actual = ready!(self.poll_input(cx))?;
            let (_, expected) = ws::decode(bytes).map_err(io::Error::other)?;
            if actual != expected {
                return Poll::Ready(Err(io::Error::other(format!(
                    "Target WebSocket message differs at part {}",
                    self.part + 1
                ))));
            }
        } else {
            ready!(Pin::new(&mut self.socket).poll_ready(cx)).map_err(io::Error::other)?;
            let (_, message) = ws::decode(bytes).map_err(io::Error::other)?;
            self.wait_for_close = message.is_close();
            Pin::new(&mut self.socket)
                .start_send(message)
                .map_err(io::Error::other)?;
        }
        self.part += 1;
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if !self.upgraded.load(Ordering::Acquire) {
            ready!(Pin::new(self.socket.get_mut()).poll_flush(cx))?;
            self.headers_sent = true;
            return Poll::Ready(Ok(()));
        }
        ready!(Pin::new(&mut self.socket).poll_flush(cx)).map_err(io::Error::other)?;
        if self.wait_for_close {
            // A device-initiated close cannot silently discard extra Target data.
            if !ready!(self.poll_input(cx))?.is_close() {
                return Poll::Ready(Err(io::Error::other(
                    "unexpected Target WebSocket message before close reply",
                )));
            }
            self.wait_for_close = false;
        }
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.socket.get_mut()).poll_shutdown(cx)
    }
}
