//! Receipt gates for timer boundaries learned from an earlier run on this recording.
use super::{SequenceRuntime, State};
use std::sync::Arc;

/// Only a Target task that actually registers can hold its learned Source event.
/// Dropping the SDK connection also releases this task's own gate.
pub struct LearnedTimerGate {
    runtime: Arc<SequenceRuntime>,
    sequence: u64,
}

impl SequenceRuntime {
    pub fn hold_learned_timer(self: &Arc<Self>, sequence: u64) -> Option<LearnedTimerGate> {
        let mut state = self.state.lock().expect("sequence runtime poisoned");
        let scheduler = &mut state.scheduler;
        if !self.session_timing
            || self.fast_gap_cap.is_none()
            || scheduler.failed()
            || scheduler.complete()
            || scheduler.source_timers.stopped
            || scheduler
                .previous()
                .is_some_and(|event| event.sequence >= sequence)
        {
            return None;
        }
        *scheduler.source_timers.learned.entry(sequence).or_default() += 1;
        Some(LearnedTimerGate {
            runtime: self.clone(),
            sequence,
        })
    }
}

impl State {
    pub(super) fn settle_timer_release(&mut self) -> super::Notifications {
        let previous = self.scheduler.previous();
        self.scheduler.drain_receipts();
        if previous != self.scheduler.previous() {
            self.record_progress();
        }
        self.notifications(true)
    }
}

impl Drop for LearnedTimerGate {
    fn drop(&mut self) {
        let mut state = self
            .runtime
            .state
            .lock()
            .expect("sequence runtime poisoned");
        let gates = &mut state.scheduler.source_timers.learned;
        if let Some(count) = gates.get_mut(&self.sequence) {
            *count -= 1;
            if *count == 0 {
                gates.remove(&self.sequence);
                if state
                    .scheduler
                    .expected()
                    .is_some_and(|head| head.sequence == self.sequence)
                    || state.scheduler.has_waiting_early_stream()
                {
                    let notifications = state.settle_timer_release();
                    drop(state);
                    self.runtime.notify(notifications);
                }
            }
        }
    }
}
