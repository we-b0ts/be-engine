//! Demand-driven refill of the shared, bounded Source event window.
use super::*;
use crate::early_reply::MAX_EVENTS;

impl State {
    pub(super) fn awaiting_requested_window(&self) -> bool {
        self.requested_buffer_until.is_some_and(|(limit, time)| {
            let scheduler = &self.scheduler;
            let end = scheduler.cursor + scheduler.buffered();
            end < limit
                && scheduler.total().is_none()
                && scheduler
                    .event_at(end.saturating_sub(1))
                    .is_some_and(|entry| entry.source.offset_micros < time)
        })
    }

    fn needs_stream_refill(&self, low_water: usize) -> bool {
        self.scheduler.buffered() <= low_water || self.awaiting_requested_window()
    }

    pub(super) fn take_stream_refill(&mut self) -> bool {
        if self
            .refill_threshold
            .is_some_and(|low_water| self.scheduler.failed() || self.needs_stream_refill(low_water))
        {
            self.refill_threshold = None;
            true
        } else {
            false
        }
    }
}

impl SequenceRuntime {
    pub(crate) fn concurrent_read_window(
        &self,
        head: SourceEvent,
    ) -> Option<crate::stream::RequestWindow> {
        self.fast_gap_cap?;
        let state = self.state.lock().expect("sequence runtime poisoned");
        if state.scheduler.expected() != Some(head) || state.scheduler.event_is_gated(head) {
            return None;
        }
        state.scheduler.overlapping_request_window(head)
    }

    pub(crate) fn overlapping_request_window(
        &self,
        index: u64,
    ) -> Option<crate::stream::RequestWindow> {
        let mut state = self.state.lock().expect("sequence runtime poisoned");
        let head = state.scheduler.expected()?;
        if head.dependency_sequence != index || state.scheduler.event_is_gated(head) {
            return None;
        }
        let window = state.scheduler.overlapping_request_window(head)?;
        if window.refilling {
            let until = head
                .offset_micros
                .saturating_add(crate::early_reply::MAX_SOURCE_GAP_MICROS)
                .saturating_add(1);
            self.extend_buffer(&mut state, until);
        }
        Some(window)
    }

    pub fn needs_stream_refill(&self, low_water: usize) -> bool {
        let state = self.state.lock().expect("sequence runtime poisoned");
        state.needs_stream_refill(low_water)
    }

    /// Park the single Source reader until the window needs more events.
    pub async fn wait_for_stream_refill(&self, low_water: usize) -> bool {
        loop {
            {
                let mut state = self.state.lock().expect("sequence runtime poisoned");
                if state.scheduler.failed() {
                    return false;
                }
                if state.needs_stream_refill(low_water) {
                    return true;
                }
                state.refill_threshold = Some(low_water);
            }
            self.stream_refill.notified().await;
        }
    }

    pub(crate) fn request_window_end(
        &self,
        head: u64,
        span: Duration,
    ) -> Option<crate::stream::RequestWindow> {
        let mut state = self.state.lock().expect("sequence runtime poisoned");
        let until = state
            .scheduler
            .expected()?
            .offset_micros
            .saturating_add(span.as_micros().try_into().ok()?);
        let window = state.scheduler.request_window_end(head, until)?;
        if window.refilling {
            // Include every event at the inclusive end, even across ingestion batches.
            self.extend_buffer(&mut state, until.saturating_add(1));
        }
        Some(window)
    }

    pub(super) fn extend_buffer(&self, state: &mut State, time: u64) {
        let scheduler = &state.scheduler;
        let end = scheduler.cursor + scheduler.buffered();
        let limit = scheduler.cursor + MAX_EVENTS;
        if scheduler.failed()
            || scheduler.total().is_some()
            || limit <= end
            || scheduler
                .event_at(end.saturating_sub(1))
                .is_some_and(|entry| entry.source.offset_micros >= time)
        {
            return;
        }
        let current = state.requested_buffer_until.unwrap_or_default();
        let requested = (limit.max(current.0), time.max(current.1));
        if requested != current {
            state.requested_buffer_until = Some(requested);
            if state.take_stream_refill() {
                self.stream_refill.notify_one();
            }
            self.changed
                .send_modify(|revision| *revision = revision.wrapping_add(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn source_reader_wakes_for_low_water_requested_lookahead_and_abort() -> Result<()> {
        use std::{future::poll_fn, pin::pin, task::Poll};
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        let event = |sequence, dependency_sequence, kind| StreamEvent {
            source: SourceEvent {
                sequence,
                dependency_sequence,
                kind,
                offset_micros: sequence,
            },
            receipt_start: None,
        };
        runtime.push_stream(
            vec![
                event(1, 0, EventKind::SessionSourceStart),
                event(2, 0, EventKind::SessionReady),
                event(3, 3, EventKind::Request),
                event(4, 3, EventKind::ResponseEnd),
            ],
            false,
        )?;

        let mut low_water = pin!(runtime.wait_for_stream_refill(2));
        assert!(
            poll_fn(|cx| Poll::Ready(low_water.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        runtime.commit_driver(1)?;
        assert!(
            poll_fn(|cx| Poll::Ready(low_water.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        runtime.commit_driver(2)?;
        assert!(tokio::time::timeout(Duration::from_secs(1), low_water).await?);

        let mut lookahead = pin!(runtime.wait_for_stream_refill(0));
        assert!(
            poll_fn(|cx| Poll::Ready(lookahead.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        assert!(
            runtime
                .request_window_end(3, Duration::from_micros(10))
                .unwrap()
                .refilling
        );
        assert!(tokio::time::timeout(Duration::from_secs(1), lookahead).await?);

        runtime.push_stream(vec![event(15, 15, EventKind::Request)], false)?;
        let mut pending = pin!(runtime.wait_for_stream_refill(0));
        assert!(
            poll_fn(|cx| Poll::Ready(pending.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        runtime.abort();
        assert!(!tokio::time::timeout(Duration::from_secs(1), pending).await?);
        Ok(())
    }

    #[test]
    fn source_refill_keeps_all_requests_at_the_match_window_boundary() -> Result<()> {
        use EventKind::{Request, ResponseEnd};
        let runtime = SequenceRuntime::streaming_session(None, []);
        let event = |sequence, dependency_sequence, kind, offset_micros| StreamEvent {
            source: SourceEvent {
                sequence,
                dependency_sequence,
                kind,
                offset_micros,
            },
            receipt_start: None,
        };
        let span = Duration::from_millis(10);
        runtime.push_stream(
            vec![event(3, 3, Request, 100), event(4, 3, ResponseEnd, 101)],
            false,
        )?;
        let window = runtime.request_window_end(3, span).unwrap();
        assert!(window.refilling);
        assert_eq!(window.end, 4);
        assert!(runtime.needs_stream_refill(1));
        runtime.push_stream(vec![event(5, 5, Request, 10_100)], false)?;
        assert!(runtime.request_window_end(3, span).unwrap().refilling);
        runtime.push_stream(
            vec![
                event(6, 6, Request, 10_100),
                event(7, 5, ResponseEnd, 10_101),
            ],
            false,
        )?;
        let window = runtime.request_window_end(3, span).unwrap();
        assert_eq!(window.end, 6);
        assert!(!window.refilling);
        assert!(!runtime.needs_stream_refill(1));
        assert_eq!(runtime.progress().matched, 0);
        Ok(())
    }
}
