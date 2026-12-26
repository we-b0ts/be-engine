use super::*;
use crate::termination::{ClientTermination, FlushReceipt, ObservedClientIo};
use std::{io, sync::Mutex};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use traffic_model::{DependencyExchangeOutcome, TerminationKind, trace::OutputKind};

#[test]
fn bodyless_responses_do_not_enter_incremental_capture() {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", "application/octet-stream".parse().unwrap());
    headers.insert("content-length", "4096".parse().unwrap());
    assert!(!is_stream(&Method::HEAD, StatusCode::OK, &headers));
    assert!(!is_stream(&Method::GET, StatusCode::NOT_MODIFIED, &headers));
    assert!(!is_stream(&Method::GET, StatusCode::NO_CONTENT, &headers));
    assert!(is_stream(&Method::GET, StatusCode::OK, &headers));
}

#[derive(Default)]
struct Host {
    record: Mutex<Option<traffic_protocol_http::events::HttpExchangeEvent>>,
    outputs: Mutex<Vec<OutputKind>>,
}

impl StreamHost for Host {
    fn activity(&self) {}
    fn source_stop_requested(&self) -> bool {
        false
    }
    fn managed_session(&self) -> bool {
        true
    }
    fn output(&self, output: OutputKind) {
        self.outputs.lock().unwrap().push(output);
    }
    fn finish(&self, event: traffic_protocol_http::events::HttpExchangeEvent) {
        *self.record.lock().unwrap() = Some(event);
    }
    fn invalidate(&self, _: &str, _: u128, _: serde_json::Value, _: bool) {}
}

struct ClosedWrite;

impl AsyncWrite for ClosedWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut TaskContext<'_>,
        _: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn test_capture(termination: &ClientTermination) -> (Arc<Host>, Capture) {
    let host = Arc::new(Host::default());
    let time = Utc::now();
    let capture = Capture::new(CaptureContext {
        host: host.clone(),
        started: Instant::now(),
        termination: termination.clone(),
        redact_headers: Vec::new(),
        drain_timeout: std::time::Duration::from_secs(1),
        requires_complete_body_rewrite: false,
        event: traffic_protocol_http::events::HttpExchangeEvent {
            observation: None,
            outcome: DependencyExchangeOutcome::Response,
            id: uuid::Uuid::new_v4(),
            timestamp: time,
            request_started_at: time,
            client_addr: None,
            upstream_addr: None,
            scheme: "http".into(),
            method: "GET".into(),
            uri: "/stream".into(),
            authority: Some("api.test".into()),
            request_headers: Default::default(),
            request_body: Bytes::new().into(),
            response_status: Some(200),
            response_headers: Some(Default::default()),
            response_body: None,
            response_stream: None,
            discovered_tcp_targets: Vec::new(),
            duration_ms: 0,
            error: None,
        },
    });
    (host, capture)
}

#[tokio::test]
async fn drop_preserves_only_the_prefix_flushed_before_a_proven_client_cancel() {
    for (fin, failed_write) in [(true, true), (false, true), (true, false)] {
        let termination = ClientTermination::default();
        let (host, mut capture) = test_capture(&termination);
        let progress = termination.delivery();
        let delivered = capture.recorded_stream.as_ref().unwrap().0.clone();
        let receipt = || FlushReceipt::new(|| {}, || {}).with_timestamp(delivered.clone());
        progress.observe_flush(receipt());
        capture.bytes(b"delivered");
        progress.observe_flush(receipt());
        progress.flushed();
        capture.bytes(b"undelivered");
        if fin {
            termination.connection_observation().observe_client_eof();
        }
        if failed_write {
            let mut writer = ObservedClientIo::new(ClosedWrite, termination);
            assert_eq!(
                writer.write(b"pending").await.unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
        }
        drop(capture);

        let record = host.record.lock().unwrap().take().unwrap();
        let stream = record.response_stream.unwrap();
        assert_eq!(stream.complete, fin && failed_write);
        if fin && failed_write {
            let end = record.outcome.termination().unwrap();
            assert_eq!(end.kind, TerminationKind::Cancelled);
            assert_eq!(stream.chunks.len(), 1);
            assert_eq!(record.response_body.unwrap().stored_len, b"delivered".len());
            assert_eq!(
                *host.outputs.lock().unwrap(),
                [OutputKind::Terminated { termination: end }]
            );
            assert!(record.error.is_none());
        } else {
            assert!(record.error.is_some());
            assert!(host.outputs.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn upstream_eof_waits_for_delivery_or_proven_client_cancellation() {
    for (flush_end, fin, write_error) in [
        (true, false, false),
        (false, true, true),
        (false, true, false),
        (false, false, true),
    ] {
        let termination = ClientTermination::default();
        let mut writer = ObservedClientIo::new(ClosedWrite, termination.clone());
        let (host, mut capture) = test_capture(&termination);
        let timestamp = capture.recorded_stream.as_ref().unwrap().0.clone();
        let receipt = || FlushReceipt::new(|| {}, || {}).with_timestamp(timestamp.clone());
        let progress = termination.delivery();
        progress.observe_flush(receipt());
        capture.bytes(b"prefix");
        progress.observe_flush(receipt());
        writer.flush().await.unwrap();
        capture.bytes(b"tail");
        progress.observe_flush(receipt());

        capture.upstream_eof();
        assert!(host.record.lock().unwrap().is_none());
        if fin {
            termination.connection_observation().observe_client_eof();
        }
        if write_error {
            assert_eq!(
                writer.write(b"end").await.unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
        }
        if flush_end {
            writer.flush().await.unwrap();
            assert!(host.record.lock().unwrap().is_some());
        }
        drop(writer);

        let event = host.record.lock().unwrap().take().unwrap();
        let stream = event.response_stream.unwrap();
        assert_eq!(stream.complete, flush_end || (fin && write_error));
        if flush_end {
            assert_eq!(event.outcome, DependencyExchangeOutcome::Response);
            assert_eq!(stream.chunks.len(), 2);
            assert!(event.error.is_none());
        } else if fin && write_error {
            let end = event.outcome.termination().unwrap();
            assert_eq!(end.kind, TerminationKind::Cancelled);
            assert_eq!(stream.chunks.len(), 1);
            assert_eq!(event.response_body.unwrap().stored_len, b"prefix".len());
            assert_eq!(
                *host.outputs.lock().unwrap(),
                [OutputKind::Terminated { termination: end }]
            );
            assert!(event.error.is_none());
        } else {
            assert!(event.error.is_some());
            assert!(host.outputs.lock().unwrap().is_empty());
        }
    }
}
