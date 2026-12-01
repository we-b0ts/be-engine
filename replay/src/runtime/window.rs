//! Demand-driven refill of the shared, bounded Source event window.
use super::*;
use crate::early_reply::MAX_EVENTS;

// Reuse all published shape postings. Limit extra streaming work when a rare
// request shape has fewer postings in the buffer than the comparison budget.
const REQUEST_PREVIEW_EVENTS: usize = 512;

impl State {
    pub(super) fn awaiting_requested_window(&self) -> bool {
        let scheduler = &self.scheduler;
        let end = scheduler.cursor + scheduler.buffered();
        scheduler.total().is_none()
            && (end < self.request_preview_end
                || self.requested_buffer_until.is_some_and(|(limit, time)| {
                    end < limit
                        && scheduler
                            .event_at(end.saturating_sub(1))
                            .is_some_and(|entry| entry.source.offset_micros < time)
                }))
    }
}

impl SequenceRuntime {
    pub fn needs_stream_refill(&self, low_water: usize) -> bool {
        let state = self.state.lock().expect("sequence runtime poisoned");
        state.scheduler.buffered() <= low_water || state.awaiting_requested_window()
    }

    pub(crate) fn buffered_request_end(&self, head: u64) -> Option<usize> {
        self.state
            .lock()
            .expect("sequence runtime poisoned")
            .scheduler
            .buffered_request_end(head)
    }

    pub(crate) fn refill_request_window(&self, head: u64) -> bool {
        let mut state = self.state.lock().expect("sequence runtime poisoned");
        let scheduler = &state.scheduler;
        if scheduler.buffered_request_end(head).is_none()
            || scheduler.total().is_some()
            || scheduler.failed()
            || scheduler.buffered() >= REQUEST_PREVIEW_EVENTS
        {
            return false;
        }
        let end = scheduler.cursor.saturating_add(REQUEST_PREVIEW_EVENTS);
        if end > state.request_preview_end {
            state.request_preview_end = end;
            self.changed
                .send_modify(|revision| *revision = revision.wrapping_add(1));
        }
        true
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
    fn request_preview_refills_by_event_count_across_source_time_gaps() -> Result<()> {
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
        runtime.push_stream(
            vec![event(3, 3, Request, 100), event(4, 3, ResponseEnd, 101)],
            false,
        )?;
        assert_eq!(runtime.buffered_request_end(3), Some(4));
        assert!(!runtime.refill_request_window(4));
        assert!(runtime.refill_request_window(3));
        assert!(runtime.needs_stream_refill(1));
        // Crossing an hour on the Source clock cannot complete a count-based refill.
        runtime.push_stream(vec![event(5, 5, Request, 3_600_000_100)], false)?;
        assert!(runtime.needs_stream_refill(1));
        let tail = (6..=REQUEST_PREVIEW_EVENTS as u64 + 2)
            .map(|seq| event(seq, 0, EventKind::PrimaryResponsePart, 3_600_000_100))
            .collect();
        runtime.push_stream(tail, false)?;
        assert!(!runtime.refill_request_window(3));
        assert!(!runtime.needs_stream_refill(1));
        assert_eq!(
            runtime.buffered_request_end(3),
            Some(REQUEST_PREVIEW_EVENTS + 2)
        );
        assert_eq!(runtime.progress().matched, 0);
        Ok(())
    }
}
