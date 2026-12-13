//! Incremental HTTP dependency capture with body-lifetime ownership.

use crate::body_capture::redact_headers;
use crate::forward::{HostHeaderPolicy, append_end_to_end_headers};
use bytes::Bytes;
use chrono::Utc;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{HeaderMap, Method, Response, StatusCode, body::Incoming};
type ProxyBody = BoxBody<Bytes, std::io::Error>;
use crate::stream::{ResponseChunk, ResponseStream};
use crate::termination::PrefixDelivery;
use http_body::{Body, Frame};
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Instant,
};
use traffic_protocol::io::delivery::FlushTimestamp;

mod end;
pub(crate) use end::{StreamEndObserver, StreamEndWriter};
#[cfg(test)]
mod tests;

pub trait StreamHost: Send + Sync {
    fn activity(&self);
    fn source_stop_requested(&self) -> bool;
    fn managed_session(&self) -> bool {
        false
    }
    fn output(&self, output: traffic_model::trace::OutputKind);
    fn finish(&self, event: crate::events::HttpExchangeEvent);
    fn invalidate(
        &self,
        reason: &str,
        elapsed_ms: u128,
        native: serde_json::Value,
        recover_after_drain: bool,
    );
}

#[derive(Clone, Default)]
pub(crate) struct RecordedStream(pub(crate) FlushTimestamp);

pub struct CaptureContext {
    pub host: Arc<dyn StreamHost>,
    pub event: crate::events::HttpExchangeEvent,
    pub started: std::time::Instant,
    pub termination: crate::termination::ClientTermination,
    pub redact_headers: Vec<String>,
    pub drain_timeout: std::time::Duration,
    pub requires_complete_body_rewrite: bool,
}
impl CaptureContext {
    fn accepts_server(&self, observed: traffic_protocol::transport::ObservedTermination) -> bool {
        !self.termination.engine_stopped()
            && self
                .termination
                .cancelled_at()
                .is_none_or(|client| client > observed.at)
    }
}

pub fn is_stream(method: &Method, status: StatusCode, headers: &HeaderMap) -> bool {
    method != Method::HEAD
        && !status.is_informational()
        && !matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
        && has_stream_content_type(headers)
}

pub fn has_stream_content_type(headers: &HeaderMap) -> bool {
    headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|value| {
            matches!(
                value
                    .split(';')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase()
                    .as_str(),
                "text/event-stream"
                    | "application/x-ndjson"
                    | "application/ndjson"
                    | "application/octet-stream"
            )
        })
}

pub fn response(upstream: Response<Incoming>, mut context: CaptureContext) -> Response<ProxyBody> {
    let upstream_termination = upstream
        .extensions()
        .get::<crate::client::UpstreamTermination>()
        .cloned();
    let (mut parts, body) = upstream.into_parts();
    context.event.response_status = Some(parts.status.as_u16());
    context.event.response_headers = Some(redact_headers(&parts.headers, &context.redact_headers));
    let requires_rewrite = context.requires_complete_body_rewrite;
    let mut capture = Capture::new(context);
    capture.upstream = upstream_termination;
    if requires_rewrite {
        capture.finish(false, Some("HTTP response rewrite requires a complete body and cannot be applied to a dependency stream".into()));
        return simple_response(
            StatusCode::BAD_GATEWAY,
            "streaming dependency response requires an incompatible complete-body rewrite",
        );
    }
    let mut headers = HeaderMap::new();
    append_end_to_end_headers(&parts.headers, &mut headers, HostHeaderPolicy::Preserve);
    // EOF is part of this stream's evidence, even when the upstream knew length.
    headers.remove(hyper::header::CONTENT_LENGTH);
    parts.headers = headers;
    if let Some(stream) = &capture.recorded_stream {
        parts.extensions.insert(stream.clone());
    }
    Response::from_parts(parts, CaptureBody::new(body, capture).boxed())
}

pub struct Capture {
    context: CaptureContext,
    payload: Vec<u8>,
    stream: ResponseStream,
    error: Option<String>,
    finished: bool,
    upstream: Option<crate::client::UpstreamTermination>,
    prefix: Arc<PrefixDelivery>,
    recorded_stream: Option<RecordedStream>,
}

impl Capture {
    pub fn new(context: CaptureContext) -> Self {
        let prefix = Arc::new(PrefixDelivery::new(context.termination.delivery()));
        prefix.queued();
        let headers_ms = context.started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let recorded_stream = context.host.managed_session().then(RecordedStream::default);
        Self {
            context,
            payload: Vec::new(),
            stream: ResponseStream {
                version: 2,
                headers_ms,
                chunks: Vec::new(),
                end_ms: headers_ms,
                complete: false,
                stopped_at_source_exit: false,
                trailers: None,
            },
            error: None,
            finished: false,
            upstream: None,
            prefix,
            recorded_stream,
        }
    }

    pub fn bytes(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.context.host.activity();
        let start = self.payload.len();
        self.payload.extend_from_slice(bytes);
        self.prefix.queued();
        self.stream.chunks.push(ResponseChunk {
            at_ms: self
                .context
                .started
                .elapsed()
                .as_millis()
                .min(u64::MAX as u128) as u64,
            start,
            end: self.payload.len(),
        });
    }

    fn invalidate(&self, error: &str) {
        let native = serde_json::json!({
            "version":1,"exchange_id":self.context.event.id,
            "client":self.context.termination.diagnosis(self.context.started),
            "server":crate::termination::observed_since(self.upstream.as_ref().and_then(|upstream| upstream.observed_since(self.context.started)), self.context.started),
            "body_complete":self.stream.complete,"prefix_flushed":self.prefix.is_complete(),
            "received_bytes":self.payload.len(),"captured_bytes":self.payload.len(),"chunks":self.stream.chunks.len()
        });
        let client = &self.context.termination;
        let transport_ended = client
            .cancelled()
            .is_some_and(|end| end.at >= self.context.started)
            || client.has_transport_failure_since(self.context.started);
        self.context.host.invalidate(
            error,
            self.context.started.elapsed().as_millis(),
            native,
            !client.engine_stopped() && transport_ended,
        );
    }

    fn server_end(&self) -> Option<traffic_protocol::transport::ObservedTermination> {
        self.upstream
            .as_ref()?
            .observed_since(self.context.started)
            .filter(|observed| self.context.accepts_server(*observed))
    }

    fn source_exit_boundary(&self) -> Option<Instant> {
        self.recorded_stream.as_ref()?;
        self.context
            .termination
            .connection_observation()
            .engine_stop_boundary()
    }

    fn can_stop_at_source_exit(&self, boundary: Instant) -> bool {
        self.recorded_stream
            .as_ref()
            .and_then(|stream| stream.0.last())
            .is_some_and(|flushed| flushed <= boundary)
            && self.context.event.outcome == traffic_model::DependencyExchangeOutcome::Response
            && self.context.event.error.is_none()
            && self.stream.trailers.is_none()
            && !self.context.event.request_body.truncated
            && boundary
                .saturating_duration_since(self.context.started)
                .as_millis()
                <= 86_400_000
            && !self
                .context
                .termination
                .has_failed_delivery_before(self.context.started, boundary)
            && self
                .context
                .termination
                .connection_observation()
                .connection_end_before(traffic_model::TerminationSide::Client, boundary)
                .is_none_or(|end| end.at < self.context.started)
            && self
                .upstream
                .as_ref()
                .and_then(|upstream| upstream.observed_since(self.context.started))
                .is_none_or(|end| end.at > boundary)
    }

    fn cancelled_prefix(&mut self) -> Option<traffic_protocol::transport::ObservedTermination> {
        let (flushed_at, receipts) = self.recorded_stream.as_ref()?.0.progress()?;
        let cancelled = self
            .context
            .termination
            .stream_cancelled_since(self.context.started)?;
        let parts = receipts.checked_sub(1)?;
        if self.error.is_some()
            || self.context.event.request_body.truncated
            || self.stream.trailers.is_some()
            || parts > self.stream.chunks.len()
            || flushed_at > cancelled.at
            || self
                .upstream
                .as_ref()
                .and_then(|upstream| upstream.observed_since(self.context.started))
                .is_some_and(|end| end.at <= cancelled.at)
        {
            return None;
        }
        self.stream.chunks.truncate(parts);
        self.payload
            .truncate(self.stream.chunks.last().map_or(0, |part| part.end));
        Some(cancelled)
    }

    pub fn finish(&mut self, eof: bool, error: Option<String>) {
        self.finish_with_client_end(eof, error, None);
    }

    fn finish_with_client_end(
        &mut self,
        eof: bool,
        error: Option<String>,
        delivered_prefix_end: Option<traffic_protocol::transport::ObservedTermination>,
    ) {
        if self.finished {
            return;
        }
        self.finished = true;
        // Closing a connection-delimited response during engine cleanup can
        // look like ordinary body EOF to Hyper. It cannot certify completion.
        let engine_stopped = self.context.termination.engine_stopped();
        let capture_error = self.error.take();
        // Body drop alone is not proof of cancellation. Only the independently
        // observed downstream termination can complete a cancelled capture.
        let client = delivered_prefix_end.or_else(|| {
            (!eof)
                .then(|| self.context.termination.cancelled())
                .flatten()
        });
        let server = (!eof && capture_error.is_none())
            .then(|| self.server_end())
            .flatten()
            .filter(|observed| self.context.accepts_server(*observed));
        let terminated = server.or(client);
        let flushed_source_stop =
            engine_stopped && capture_error.is_none() && self.prefix.is_complete();
        let session_source_exit = self.source_exit_boundary().filter(|&boundary| {
            flushed_source_stop && !eof && error.is_none() && self.can_stop_at_source_exit(boundary)
        });
        let session_source_stop = session_source_exit.is_some();
        let managed_session = self.recorded_stream.is_some();
        let source_stop = session_source_stop
            || (!managed_session
                && flushed_source_stop
                && self.context.host.source_stop_requested());
        let cleanup_error = engine_stopped.then(|| {
            "HTTP dependency response ended during engine cleanup before capture completed".into()
        });
        self.error = if session_source_stop {
            None
        } else if managed_session {
            capture_error.or(error).or(cleanup_error)
        } else {
            capture_error.or(cleanup_error).or(error)
        };
        if server.is_none()
            && client.is_some()
            && delivered_prefix_end.is_none()
            && !self.prefix.is_complete()
            && self.error.is_none()
        {
            self.error =
                Some("HTTP response prefix was not flushed before client cancellation".into());
        }
        if let Some(observed) = server {
            match self.prefix.is_complete().then(|| {
                self.context
                    .termination
                    .propagate_server(observed.termination)
            }) {
                None => {
                    self.error = Some(
                        "HTTP response prefix was not flushed before server termination".into(),
                    )
                }
                Some(Ok(())) => self.error = None,
                Some(Err(error)) => {
                    self.error = Some(format!(
                        "failed to forward HTTP server termination: {error}"
                    ))
                }
            }
        }
        let end = session_source_exit.or(terminated.map(|observed| observed.at));
        let duration = end.map_or_else(
            || self.context.started.elapsed(),
            |at| at.saturating_duration_since(self.context.started),
        );
        self.stream.complete =
            !engine_stopped && (eof || terminated.is_some()) && self.error.is_none();
        self.stream.stopped_at_source_exit = session_source_stop;
        self.stream.end_ms = duration.as_millis().min(u64::MAX as u128) as u64;
        let mut event = self.context.event.clone();
        event.timestamp =
            end.map_or_else(Utc::now, traffic_protocol::transport::observed_wall_time);
        event.duration_ms = duration.as_millis();
        if let Some(observed) = terminated {
            event.outcome =
                traffic_model::DependencyExchangeOutcome::Terminated(observed.termination);
            if self.error.is_none() {
                self.context
                    .host
                    .output(traffic_model::trace::OutputKind::Terminated {
                        termination: observed.termination,
                    });
            }
        } else if source_stop {
            self.context
                .host
                .output(traffic_model::trace::OutputKind::TargetStop);
        }
        event.error = self.error.clone();
        if !self.stream.complete && !source_stop {
            let reason = event.error.as_deref().unwrap_or(
                "HTTP dependency stream ended without EOF or observed client termination",
            );
            self.invalidate(reason);
        }
        event.response_body = Some(Bytes::from(std::mem::take(&mut self.payload)).into());
        event.response_stream = Some(self.stream.clone());
        self.context.host.finish(event);
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        if let Some(cancelled) = self.cancelled_prefix() {
            self.finish_with_client_end(false, None, Some(cancelled));
            return;
        }
        let error = if self.context.termination.cancelled_at().is_some() {
            None
        } else {
            Some("HTTP dependency response body was dropped before EOF without observed client termination".into())
        };
        self.finish(false, error);
    }
}

pub struct CaptureBody {
    body: Incoming,
    capture: Option<Capture>,
    prefix: Arc<PrefixDelivery>,
    ending: Option<PendingServerEnd>,
}

impl CaptureBody {
    pub fn new(body: Incoming, capture: Capture) -> Self {
        Self {
            body,
            prefix: capture.prefix.clone(),
            capture: Some(capture),
            ending: None,
        }
    }
    pub fn prefix_is_complete(&self) -> bool {
        self.prefix.is_complete()
    }
    pub fn finish(&mut self, eof: bool, error: Option<String>) {
        if let Some(capture) = &mut self.capture {
            capture.finish(eof, error);
        }
    }

    fn finish_at_source_exit(&mut self) {
        let pending_error = self
            .ending
            .as_ref()
            .and_then(|ending| ending.error.as_ref())
            .map(ToString::to_string);
        self.finish(false, pending_error);
    }
}

impl Drop for CaptureBody {
    fn drop(&mut self) {
        if self
            .capture
            .as_ref()
            .and_then(Capture::source_exit_boundary)
            .is_some()
        {
            self.finish_at_source_exit();
        }
    }
}

struct PendingServerEnd {
    flush: Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + Sync>>,
    error: Option<std::io::Error>,
}

impl Body for CaptureBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        let Some(capture) = &mut this.capture else {
            return Poll::Ready(None);
        };
        if capture.source_exit_boundary().is_some() {
            if capture.finished {
                return Poll::Ready(None);
            }
            this.finish_at_source_exit();
            return Poll::Ready(Some(Err(std::io::Error::other(
                "HTTP connection closed after Source exit",
            ))));
        }
        if let Some(ending) = &mut this.ending {
            match ending.flush.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => {
                    let error = ending.error.take().expect("pending upstream termination");
                    this.ending = None;
                    if let Err(flush_error) = result {
                        capture.error = Some(flush_error.to_string());
                    }
                    capture.finish(false, Some(error.to_string()));
                    return Poll::Ready(Some(Err(error)));
                }
            }
        }
        match Pin::new(&mut this.body).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(bytes) = frame.data_ref() {
                    capture.bytes(bytes);
                }
                if let Some(trailers) = frame.trailers_ref() {
                    capture.stream.trailers =
                        Some(redact_headers(trailers, &capture.context.redact_headers));
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                let capture = this.capture.take().expect("active stream capture");
                capture.upstream_eof();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(error))) => {
                if capture.error.is_none() && capture.server_end().is_some() {
                    let prefix = capture.prefix.clone();
                    let budget = capture.context.drain_timeout;
                    this.ending = Some(PendingServerEnd {
                        flush: Box::pin(async move {
                            tokio::time::timeout(budget, prefix.wait()).await.map_err(|_| std::io::Error::other("HTTP response prefix flush exceeded dependency cleanup budget"))
                        }),
                        error: Some(std::io::Error::other(error)),
                    });
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                capture.finish(
                    false,
                    Some(format!("HTTP dependency stream read failed: {error}")),
                );
                Poll::Ready(Some(Err(std::io::Error::other(error))))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

fn simple_response(status: StatusCode, body: &str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .body(
            Full::new(Bytes::copy_from_slice(body.as_bytes()))
                .map_err(|never: std::convert::Infallible| match never {})
                .boxed(),
        )
        .expect("static response")
}
