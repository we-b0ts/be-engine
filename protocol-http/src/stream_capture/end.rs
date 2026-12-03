//! Keep a managed stream's semantic outcome open until its HTTP writer flushes EOF.
use super::Capture;
use std::sync::{Arc, Mutex, Weak};

#[derive(Clone, Default)]
pub(crate) struct StreamEndObserver(Arc<Mutex<Weak<StreamEndWriter>>>);

impl StreamEndObserver {
    pub(crate) fn writer(&self) -> Arc<StreamEndWriter> {
        let writer = Arc::new(StreamEndWriter::default());
        *self.0.lock().expect("HTTP stream writer poisoned") = Arc::downgrade(&writer);
        writer
    }
}

// Only the live HTTP writer owns this queue. Pending captures also hold connection
// observations, so letting those observations own the writer would retain both.
#[derive(Default)]
pub(crate) struct StreamEndWriter(Mutex<Vec<Capture>>);

impl StreamEndWriter {
    pub(crate) fn flushed(&self) {
        let pending = std::mem::take(&mut *self.0.lock().expect("HTTP stream ends poisoned"));
        for mut capture in pending {
            capture.finish(true, None);
        }
    }
}

impl Drop for StreamEndWriter {
    fn drop(&mut self) {
        for capture in self
            .0
            .get_mut()
            .expect("HTTP stream ends poisoned")
            .drain(..)
        {
            capture.end_not_delivered();
        }
    }
}

impl Capture {
    pub(super) fn upstream_eof(mut self) {
        if self.recorded_stream.is_none() {
            self.finish(true, None);
            return;
        }
        let writer = self
            .context
            .termination
            .stream_ends
            .0
            .lock()
            .expect("HTTP stream writer poisoned")
            .upgrade();
        if let Some(writer) = writer {
            writer
                .0
                .lock()
                .expect("HTTP stream ends poisoned")
                .push(self);
        } else {
            self.end_not_delivered();
        }
    }

    fn end_not_delivered(mut self) {
        if let Some(boundary) = self.source_exit_boundary()
            && self.prefix.is_complete()
            && self.can_stop_at_source_exit(boundary)
        {
            self.finish(false, None);
        } else if !self.context.termination.engine_stopped()
            && let Some(cancelled) = self.cancelled_prefix()
        {
            self.finish_with_client_end(false, None, Some(cancelled));
        } else {
            self.finish(
                true,
                Some(
                    "HTTP response end was not flushed and peer cancellation was not established"
                        .into(),
                ),
            );
        }
    }
}
