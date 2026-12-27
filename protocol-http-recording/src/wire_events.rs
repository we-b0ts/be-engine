//! Recording commits response boundaries on the HTTP writer's actual flush.
use super::termination::{ClientTermination, DeliveryProgress, FlushReceipt};
use crate::stream_capture::RecordedStream;
use std::sync::Arc;

pub trait CaptureWire: Send + Sync {
    fn wire_terminal(&self) -> bool;
    fn reserve(&self, kind: OutputKind) -> FlushReceipt;
    fn failed(&self, termination: Option<traffic_model::DependencyTermination>);
}
use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, combinators::BoxBody};
use hyper::Response;
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use traffic_model::trace::OutputKind;

type WireBody = BoxBody<Bytes, std::io::Error>;

#[cfg(test)]
mod tests;

struct ObservedBody {
    inner: Option<WireBody>,
    recorded_stream: Option<RecordedStream>,
    capture: Arc<dyn CaptureWire>,
    termination: ClientTermination,
    progress: DeliveryProgress,
    finished: bool,
}

impl ObservedBody {
    fn new(
        inner: WireBody,
        capture: Arc<dyn CaptureWire>,
        termination: ClientTermination,
        recorded_stream: Option<RecordedStream>,
    ) -> Self {
        let finished = inner.is_end_stream();
        let body = Self {
            inner: Some(inner),
            recorded_stream,
            capture,
            progress: termination.delivery(),
            termination,
            finished,
        };
        body.observe_flush(if finished {
            OutputKind::End
        } else {
            OutputKind::Headers
        });
        body
    }

    fn failed(&self) {
        if !self.capture.wire_terminal() {
            self.capture.failed(
                self.termination
                    .connection_observation()
                    .peer_snapshot()
                    .map(|ended| ended.termination),
            );
        }
    }

    fn observe_flush(&self, kind: OutputKind) {
        let mut receipt = self.capture.reserve(kind);
        if matches!(kind, OutputKind::Headers | OutputKind::Part)
            && let Some(stream) = &self.recorded_stream
        {
            receipt = receipt.with_timestamp(stream.0.clone());
        }
        self.progress.observe_flush(receipt);
    }
}

impl Body for ObservedBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(None);
        }
        let inner = this.inner.as_mut().expect("live response body");
        let frame = match Pin::new(&mut *inner).poll_frame(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(frame) => frame,
        };
        match &frame {
            Some(Err(_)) => {
                this.failed();
                this.finished = true;
            }
            _ => {
                this.finished = frame.is_none() || inner.is_end_stream();
                let kind = if this.finished {
                    OutputKind::End
                } else {
                    OutputKind::Part
                };
                let empty_part = matches!(&frame, Some(Ok(frame)) if frame.data_ref().is_some_and(Bytes::is_empty))
                    && !this.finished;
                if !empty_part {
                    this.observe_flush(kind);
                }
            }
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.finished
            || self
                .inner
                .as_ref()
                .expect("live response body")
                .is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.as_ref().expect("live response body").size_hint()
    }
}

impl Drop for ObservedBody {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        if self.recorded_stream.is_some() {
            // The shutdown marker can arrive during drop. Settle Session
            // stream evidence before reporting generic delivery failure.
            drop(self.inner.take());
        }
        self.failed();
    }
}

pub fn record(
    mut response: Response<WireBody>,
    capture: Option<Arc<dyn CaptureWire>>,
    termination: ClientTermination,
) -> Response<WireBody> {
    let Some(capture) = capture else {
        return response;
    };
    if capture.wire_terminal() {
        return response;
    }
    let recorded_stream = response.extensions_mut().remove::<RecordedStream>();
    response.map(|body| ObservedBody::new(body, capture, termination, recorded_stream).boxed())
}
