//! Cancellable Target waits scheduled against the Source session's monotonic offsets.
use super::{SequenceRuntime, State};
use crate::SourceEvent;
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::oneshot;

type Key = (u64, u64); // Source deadline, registration ID

#[derive(Debug, Default)]
pub(crate) struct SourceTimers {
    next_id: u64,
    waiting: BTreeMap<Key, Option<oneshot::Sender<SourceEvent>>>,
    stopped: bool,
}

impl SourceTimers {
    pub(crate) fn gates(&self, event: SourceEvent) -> bool {
        self.waiting
            .first_key_value()
            .is_some_and(|(&(deadline, _), _)| deadline <= event.offset_micros)
    }

    pub(super) fn stop(&mut self) {
        self.stopped = true;
        self.waiting.clear();
    }

    pub(super) fn at_frontier(&mut self, expected: SourceEvent) {
        // Keep each due registration as a gate until its SDK has received the
        // wake, or until the owner drops the wait. Only inspect due timers.
        for ready in self
            .waiting
            .range_mut(..=(expected.offset_micros, u64::MAX))
            .map(|(_, slot)| slot)
        {
            if let Some(sender) = ready.take() {
                let _ = sender.send(expected);
            }
        }
    }
}

/// Holds a frontier only while a real Target wait can receive its wake.
/// Dropping the handle (including peer cancellation) always releases its gate.
pub struct SourceTimerWait {
    runtime: Arc<SequenceRuntime>,
    key: Key,
    reached: oneshot::Receiver<SourceEvent>,
    pub registered_after: Option<SourceEvent>,
}

impl SourceTimerWait {
    pub fn deadline_micros(&self) -> u64 {
        self.key.0
    }

    /// Returns None when the Source stops or the session closes before the deadline.
    pub async fn reached(&mut self) -> Option<SourceEvent> {
        (&mut self.reached).await.ok()
    }
}

impl SequenceRuntime {
    pub fn register_source_timer(
        self: &Arc<Self>,
        delay: impl FnOnce(u64) -> anyhow::Result<u64>,
    ) -> anyhow::Result<Option<SourceTimerWait>> {
        if !self.session_timing || self.fast_gap_cap.is_none() {
            return Ok(None);
        }
        let mut state = self.state.lock().expect("sequence runtime poisoned");
        let scheduler = &mut state.scheduler;
        if scheduler.source_timers.stopped || scheduler.failed() || scheduler.complete() {
            return Ok(None);
        }
        let registered_after = scheduler.previous();
        let offset = registered_after.map_or(0, |event| event.offset_micros);
        let deadline = offset.saturating_add(delay(offset)?);
        let timers = &mut scheduler.source_timers;
        let key = (deadline, timers.next_id);
        timers.next_id = timers
            .next_id
            .checked_add(1)
            .expect("Source timer ID overflow");
        let (wake, reached) = oneshot::channel();
        timers.waiting.insert(key, Some(wake));
        state.notify_source_timers();
        Ok(Some(SourceTimerWait {
            runtime: self.clone(),
            key,
            reached,
            registered_after,
        }))
    }

    pub fn source_timer_due(&self, sequence: u64) -> bool {
        let state = self.state.lock().expect("sequence runtime poisoned");
        state.scheduler.expected().is_some_and(|event| {
            event.sequence == sequence && state.scheduler.source_timers.gates(event)
        })
    }
}

impl State {
    pub(super) fn notify_source_timers(&mut self) {
        if self.scheduler.source_timers.waiting.is_empty() {
            return;
        }
        if self.scheduler.failed() || self.scheduler.complete() {
            self.scheduler.source_timers.stop();
        } else if !self.message_batch_reserved
            && let Some(event) = self.scheduler.expected()
        {
            // An already reserved batch belongs to its writer until it publishes.
            self.scheduler.source_timers.at_frontier(event);
        }
    }
}

impl Drop for SourceTimerWait {
    fn drop(&mut self) {
        let mut state = self
            .runtime
            .state
            .lock()
            .expect("sequence runtime poisoned");
        let was_due = state
            .scheduler
            .expected()
            .is_some_and(|event| event.offset_micros >= self.key.0);
        if state
            .scheduler
            .source_timers
            .waiting
            .remove(&self.key)
            .is_some()
            && was_due
        {
            let previous = state.scheduler.previous();
            state.scheduler.drain_receipts();
            if previous != state.scheduler.previous() {
                state.record_progress();
            }
            let notifications = state.notifications(true);
            drop(state);
            self.runtime.notify(notifications);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EventKind, StreamEvent};
    use std::time::Duration;

    fn driver(seq: u64, offset: u64, kind: EventKind) -> StreamEvent {
        StreamEvent {
            source: SourceEvent {
                sequence: seq,
                offset_micros: offset,
                dependency_sequence: 0,
                kind,
            },
            receipt_start: None,
        }
    }

    #[tokio::test]
    async fn timers_survive_refill_and_hold_shared_due_sequence_until_delivered_or_cancelled() {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        runtime
            .push_stream(vec![driver(1, 111, EventKind::SessionSourceStart)], false)
            .unwrap();
        runtime.commit_driver(1).unwrap();
        let mut first = runtime
            .register_source_timer(|_| Ok(5_000_000))
            .unwrap()
            .unwrap();
        let mut second = runtime
            .register_source_timer(|_| Ok(6_000_000))
            .unwrap()
            .unwrap();
        let cancelled = runtime.register_source_timer(|_| Ok(1)).unwrap().unwrap();
        drop(cancelled);
        runtime
            .push_stream(vec![driver(2, 120, EventKind::SessionReady)], false)
            .unwrap();
        runtime.commit_driver(2).unwrap();
        runtime
            .push_stream(
                vec![driver(3, 10_000_000, EventKind::PrimaryRequest)],
                false,
            )
            .unwrap();
        assert_eq!(first.reached().await.unwrap().sequence, 3);
        assert_eq!(second.reached().await.unwrap().sequence, 3);
        assert!(runtime.commit_driver(3).is_err());
        drop(first);
        assert!(runtime.commit_driver(3).is_err());
        drop(second);
        runtime.commit_driver(3).unwrap();
        let mut never = runtime
            .register_source_timer(|_| Ok(u64::MAX))
            .unwrap()
            .unwrap();
        runtime
            .push_stream(vec![driver(4, 10_000_001, EventKind::SessionStop)], true)
            .unwrap();
        runtime.commit_driver(4).unwrap();
        assert!(never.reached().await.is_none());
        assert!(runtime.register_source_timer(|_| Ok(0)).unwrap().is_none());
    }
}
