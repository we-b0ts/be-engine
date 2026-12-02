//! Cancellable Target waits scheduled against the Source session's monotonic offsets.
use super::{SequenceRuntime, State};
use crate::{EventKind, SourceEvent};
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::oneshot;
use tokio::time::{Duration, Instant};

type Key = (u64, u64); // Source deadline, registration ID
type Wake = (SourceEvent, Option<Duration>);

#[derive(Debug)]
struct Registration {
    send: Option<oneshot::Sender<Wake>>,
    registered_at: Instant,
    allow_stall_wake: bool,
}

#[derive(Debug, Default)]
pub(crate) struct SourceTimers {
    next_id: u64,
    waiting: BTreeMap<Key, Registration>,
    pub(super) stopped: bool,
    checking_stalls: bool,
    pub(super) learned: BTreeMap<u64, usize>,
}

impl SourceTimers {
    pub(crate) fn gates(&self, event: SourceEvent) -> bool {
        self.learned.contains_key(&event.sequence) || self.deadline_due(event.offset_micros)
    }

    pub(crate) fn gates_window(&self, from: u64, end: SourceEvent) -> bool {
        self.deadline_due(end.offset_micros)
            || self.learned.range(from..=end.sequence).next().is_some()
    }

    fn deadline_due(&self, offset: u64) -> bool {
        self.waiting
            .first_key_value()
            .is_some_and(|(&(deadline, _), _)| deadline <= offset)
    }

    pub(super) fn stop(&mut self) {
        self.stopped = true;
        self.waiting.clear();
        self.learned.clear();
    }

    pub(super) fn at_frontier(&mut self, expected: SourceEvent) {
        // Keep each due registration as a gate until its SDK has received the
        // wake, or until the owner drops the wait. Only inspect due timers.
        for ready in self
            .waiting
            .range_mut(..=(expected.offset_micros, u64::MAX))
            .map(|(_, slot)| slot)
        {
            if let Some(sender) = ready.send.take() {
                let _ = sender.send((expected, None));
            }
        }
    }
}

/// Holds a frontier only while a real Target wait can receive its wake.
/// Dropping the handle (including peer cancellation) always releases its gate.
pub struct SourceTimerWait {
    runtime: Arc<SequenceRuntime>,
    key: Key,
    reached: oneshot::Receiver<Wake>,
    stalled_for: Option<Duration>,
    pub registered_after: Option<SourceEvent>,
}

impl SourceTimerWait {
    pub fn deadline_micros(&self) -> u64 {
        self.key.0
    }

    /// Returns None when the Source stops or the session closes before the deadline.
    pub async fn reached(&mut self) -> Option<SourceEvent> {
        let (event, stalled_for) = (&mut self.reached).await.ok()?;
        self.stalled_for = stalled_for;
        Some(event)
    }

    pub fn stalled_for(&self) -> Option<Duration> {
        self.stalled_for
    }
}

impl SequenceRuntime {
    pub fn register_source_timer(
        self: &Arc<Self>,
        allow_stall_wake: bool,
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
        timers.waiting.insert(
            key,
            Registration {
                send: Some(wake),
                registered_at: Instant::now(),
                allow_stall_wake,
            },
        );
        if allow_stall_wake && !timers.checking_stalls {
            timers.checking_stalls = true;
            tokio::spawn(Self::check_stalled_requests(Arc::downgrade(self)));
        }
        state.notify_source_timers();
        Ok(Some(SourceTimerWait {
            runtime: self.clone(),
            key,
            reached,
            stalled_for: None,
            registered_after,
        }))
    }

    pub fn source_timer_due(&self, sequence: u64) -> bool {
        let state = self.state.lock().expect("sequence runtime poisoned");
        state.scheduler.expected().is_some_and(|event| {
            event.sequence == sequence && state.scheduler.source_timers.gates(event)
        })
    }

    // One sampler per fast Session with active waits. Ordinary Source progress
    // doesn't schedule new jobs or wake every timer. A request can depend on a
    // timer nominally just beyond it, so let a stationary request clock tick.
    async fn check_stalled_requests(runtime: std::sync::Weak<Self>) {
        let mut observed = None;
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let Some(runtime) = runtime.upgrade() else {
                return;
            };
            let mut state = runtime.state.lock().expect("sequence runtime poisoned");
            let scheduler = &mut state.scheduler;
            if scheduler.source_timers.waiting.is_empty() {
                scheduler.source_timers.checking_stalls = false;
                return;
            }
            let head = scheduler.expected().filter(|event| {
                event.kind == EventKind::Request && !scheduler.event_is_gated(*event)
            });
            let Some(head) = head else {
                observed = None;
                continue;
            };
            let now = Instant::now();
            let Some((_, since)) = observed.filter(|(seq, _)| *seq == head.sequence) else {
                observed = Some((head.sequence, now));
                continue;
            };
            let elapsed = now - since;
            let projected = head
                .offset_micros
                .saturating_add(elapsed.as_micros().try_into().unwrap_or(u64::MAX));
            // Look only at deadlines within the measured stationary interval.
            // A fresh registration cannot inherit time spent waiting before it existed.
            let timers = &mut scheduler.source_timers.waiting;
            let due: Vec<_> = timers
                .range(..=(projected, u64::MAX))
                .filter_map(|(key, registration)| {
                    let remaining = Duration::from_micros(key.0.saturating_sub(head.offset_micros));
                    (registration.allow_stall_wake
                        && registration.send.is_some()
                        && now - registration.registered_at >= remaining)
                        .then_some(*key)
                })
                .collect();
            for key in due {
                if let Some(sender) = timers.remove(&key).and_then(|r| r.send) {
                    let _ = sender.send((head, Some(elapsed)));
                }
            }
        }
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
            let notifications = state.settle_timer_release();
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

    #[tokio::test(start_paused = true)]
    async fn stationary_dependency_can_wake_a_timer_without_accepting_the_request() {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        let mut request = driver(30, 1_001_000, EventKind::Request);
        request.source.dependency_sequence = 30;
        runtime
            .push_stream(
                vec![
                    driver(10, 1_000_000, EventKind::SessionReady),
                    driver(20, 1_000_500, EventKind::PrimaryRequest),
                    request,
                ],
                false,
            )
            .unwrap();
        runtime.commit_driver(10).unwrap();
        let mut free = runtime
            .register_source_timer(true, |_| Ok(51_000))
            .unwrap()
            .unwrap();
        let mut bounded = runtime
            .register_source_timer(false, |_| Ok(51_000))
            .unwrap()
            .unwrap();
        // A slow primary driver or output cannot manufacture a timer wake.
        assert!(
            tokio::time::timeout(Duration::from_secs(5), free.reached())
                .await
                .is_err()
        );
        runtime.commit_driver(20).unwrap();
        // The earlier stall cannot shorten this request's measured interval.
        assert!(
            tokio::time::timeout(Duration::from_millis(40), free.reached())
                .await
                .is_err()
        );
        let event = tokio::time::timeout(Duration::from_millis(100), free.reached())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(event.sequence, 30);
        assert!(free.stalled_for().unwrap() >= Duration::from_millis(50));
        assert_eq!(runtime.progress().last_sequence, Some(20));
        assert!(
            tokio::time::timeout(Duration::from_secs(1), bounded.reached())
                .await
                .is_err()
        );
        // A new timer at the same stuck request has to wait its own remainder.
        let mut next = runtime
            .register_source_timer(true, |_| Ok(50_500))
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(40), next.reached())
                .await
                .is_err()
        );
        assert_eq!(next.reached().await.unwrap().sequence, 30);
        assert!(runtime.admit(30).is_ok());
    }

    #[tokio::test]
    async fn timers_survive_refill_and_hold_shared_due_sequence_until_delivered_or_cancelled() {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        runtime
            .push_stream(vec![driver(1, 111, EventKind::SessionSourceStart)], false)
            .unwrap();
        runtime.commit_driver(1).unwrap();
        let mut first = runtime
            .register_source_timer(true, |_| Ok(5_000_000))
            .unwrap()
            .unwrap();
        let mut second = runtime
            .register_source_timer(true, |_| Ok(6_000_000))
            .unwrap()
            .unwrap();
        let cancelled = runtime
            .register_source_timer(true, |_| Ok(1))
            .unwrap()
            .unwrap();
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
            .register_source_timer(true, |_| Ok(u64::MAX))
            .unwrap()
            .unwrap();
        runtime
            .push_stream(vec![driver(4, 10_000_001, EventKind::SessionStop)], true)
            .unwrap();
        runtime.commit_driver(4).unwrap();
        assert!(never.reached().await.is_none());
        assert!(
            runtime
                .register_source_timer(true, |_| Ok(0))
                .unwrap()
                .is_none()
        );
    }
}
