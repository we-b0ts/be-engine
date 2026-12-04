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
        state.scheduler.buffered() <= low_water || state.awaiting_requested_window()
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
            self.changed
                .send_modify(|revision| *revision = revision.wrapping_add(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
