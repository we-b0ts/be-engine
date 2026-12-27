//! Confirm delivery when an HTTP response starts after a downstream TCP FIN.

use super::{ClientTermination, IoLayer, IoOperation, ObservedTermination};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::time::{Instant, Sleep};
use traffic_model::TerminationKind;

pub enum LateResponseDelivery {
    Delivered,
    Cancelled {
        fin: ObservedTermination,
        confirmed_at: std::time::Instant,
    },
    Unconfirmed,
}

#[derive(Default)]
pub(super) struct LateResponseObserver {
    pending: AtomicBool,
    response: Mutex<Option<LateResponse>>,
}

struct LateResponse {
    fin: ObservedTermination,
    acknowledged_before: u64,
    deadline: Instant,
    settle: Box<dyn FnOnce(LateResponseDelivery) + Send>,
}

impl ClientTermination {
    pub fn after_fin(&self) -> Option<ObservedTermination> {
        self.observed()
            .filter(|end| end.termination.kind == TerminationKind::Eof)
    }

    pub fn confirm_late_response(
        &self,
        fin: ObservedTermination,
        timeout: Duration,
        settle: impl FnOnce(LateResponseDelivery) + Send + 'static,
    ) {
        let Some(before) = self
            .control
            .as_ref()
            .and_then(|control| control.write_progress().ok())
        else {
            settle(LateResponseDelivery::Unconfirmed);
            return;
        };
        let response = LateResponse {
            fin,
            acknowledged_before: before.acknowledged,
            deadline: Instant::now() + timeout,
            settle: Box::new(settle),
        };
        let mut pending = self
            .late_response
            .response
            .lock()
            .expect("HTTP late response poisoned");
        if pending.is_some() || before.pending {
            // A prior write still owns part of the transport counters.
            drop(pending);
            (response.settle)(LateResponseDelivery::Unconfirmed);
            return;
        }
        *pending = Some(response);
        self.late_response.pending.store(true, Ordering::Release);
    }

    pub(super) fn poll_late_response(
        &self,
        cx: &mut Context<'_>,
        poll_again: &mut Option<Pin<Box<Sleep>>>,
    ) -> Poll<io::Result<()>> {
        if !self.late_response.pending.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        if let Some(wait) = poll_again.as_mut()
            && wait.as_mut().poll(cx).is_pending()
        {
            return Poll::Pending;
        }
        let mut pending = self
            .late_response
            .response
            .lock()
            .expect("HTTP late response poisoned");
        let response = pending.as_ref().expect("pending HTTP response");
        if let Some(result) = response.delivery(self, true) {
            let delivered = matches!(result, LateResponseDelivery::Delivered);
            let response = pending.take().expect("pending HTTP response");
            self.late_response.pending.store(false, Ordering::Release);
            drop(pending);
            *poll_again = None;
            (response.settle)(result);
            return Poll::Ready(if delivered {
                Ok(())
            } else {
                Err(io::Error::other(
                    "late HTTP response delivery was not confirmed",
                ))
            });
        }
        let deadline = response
            .deadline
            .min(Instant::now() + Duration::from_millis(5));
        let wait = poll_again.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
        wait.as_mut().reset(deadline);
        if wait.as_mut().poll(cx).is_ready() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    pub(super) fn abandon_late_response(&self) {
        if !self.late_response.pending.swap(false, Ordering::AcqRel) {
            return;
        }
        let response = self
            .late_response
            .response
            .lock()
            .expect("HTTP late response poisoned")
            .take();
        if let Some(response) = response {
            let result = response
                .delivery(self, false)
                .unwrap_or(LateResponseDelivery::Unconfirmed);
            (response.settle)(result);
        }
    }
}

impl LateResponse {
    fn delivery(&self, client: &ClientTermination, flushed: bool) -> Option<LateResponseDelivery> {
        let control = client
            .control
            .as_ref()
            .expect("late HTTP response has a socket");
        if let Ok(Some(error)) = control.take_error() {
            client.observe_io_error(IoLayer::Transport, IoOperation::Flush, &error);
        }
        let Ok(progress) = control.write_progress() else {
            return Some(LateResponseDelivery::Unconfirmed);
        };
        let reset = client.cancelled().filter(|closed| closed.at >= self.fin.at);
        // Linux can report EPIPE for a reset received in CLOSE_WAIT. Use it
        // only with independent FIN and closed-socket evidence.
        let rejected = progress.closed && client.observed_broken_pipe_since(self.fin.at);
        if !client.engine_stopped() && (reset.is_some() || rejected) {
            return Some(if progress.acknowledged == self.acknowledged_before {
                LateResponseDelivery::Cancelled {
                    fin: self.fin,
                    confirmed_at: reset.map_or_else(std::time::Instant::now, |reset| reset.at),
                }
            } else {
                LateResponseDelivery::Unconfirmed
            });
        }
        if client.engine_stopped() || progress.closed || Instant::now() >= self.deadline {
            Some(LateResponseDelivery::Unconfirmed)
        } else if flushed && !progress.pending && progress.acknowledged > self.acknowledged_before {
            Some(LateResponseDelivery::Delivered)
        } else {
            None
        }
    }
}
