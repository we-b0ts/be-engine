//! Cancellable Target waits scheduled against the Source session's monotonic offsets.
use super::{SequenceRuntime, State};
use crate::{EventKind, SourceEvent};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::oneshot;
use tokio::time::{Duration, Instant};
use uuid::Uuid;

type Key = (u64, u64); // Source deadline, registration ID
type Wake = (SourceEvent, Option<Duration>);
const WAKE_WINDOW_TOLERANCE_MICROS: u64 = 10_000;

/// The inclusive Source clock interval in which an inferred timer may wake.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceWakeWindow {
    pub earliest_offset_micros: u64,
    pub latest_offset_micros: u64,
}

impl SourceWakeWindow {
    fn infer(after: u64, before: u64, delay: u64) -> Self {
        Self {
            earliest_offset_micros: after
                .saturating_add(delay)
                .saturating_sub(WAKE_WINDOW_TOLERANCE_MICROS),
            latest_offset_micros: before
                .max(after)
                .saturating_add(delay)
                .saturating_add(WAKE_WINDOW_TOLERANCE_MICROS),
        }
    }

    pub fn validate(self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.earliest_offset_micros <= self.latest_offset_micros,
            "timer wake window ends before it starts"
        );
        Ok(())
    }
}

#[derive(Debug)]
struct Registration {
    send: Option<oneshot::Sender<Wake>>,
    registered_at: Instant,
    earliest_stall_offset: Option<u64>,
    case: Option<Uuid>,
}

#[derive(Debug, Default)]
pub(crate) struct SourceTimers {
    next_id: u64,
    waiting: BTreeMap<Key, Registration>,
    stall_deadlines: BTreeMap<Key, Key>,
    primary_response_case: Option<(u64, Uuid)>,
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
        self.stall_deadlines.clear();
        self.learned.clear();
    }

    fn remove(&mut self, key: Key) -> Option<Registration> {
        let registration = self.waiting.remove(&key)?;
        if let Some(offset) = registration.earliest_stall_offset {
            self.stall_deadlines.remove(&(offset, key.1));
        }
        Some(registration)
    }

    pub(super) fn at_frontier(&mut self, expected: SourceEvent) {
        // Keep each due registration as a gate until its SDK has received the
        // wake, or until the owner drops the wait. Only inspect due timers.
        for (&(_, id), ready) in self
            .waiting
            .range_mut(..=(expected.offset_micros, u64::MAX))
        {
            if let Some(sender) = ready.send.take() {
                if let Some(offset) = ready.earliest_stall_offset {
                    self.stall_deadlines.remove(&(offset, id));
                }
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
    pub registered_before: Option<SourceEvent>,
    pub wake_window: Option<SourceWakeWindow>,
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
        cached_window: Option<SourceWakeWindow>,
        delay: impl FnOnce(u64) -> anyhow::Result<u64>,
    ) -> anyhow::Result<Option<SourceTimerWait>> {
        self.register_source_timer_for_case(None, allow_stall_wake, cached_window, delay)
    }

    /// A Case-owned wait can interpolate a stationary clock only while the
    /// driver is waiting for a primary response from that Case.
    pub fn register_source_timer_for_case(
        self: &Arc<Self>,
        case: Option<Uuid>,
        allow_stall_wake: bool,
        cached_window: Option<SourceWakeWindow>,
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
        let registered_before = scheduler.expected();
        let offset = registered_after.map_or(0, |event| event.offset_micros);
        let remaining = delay(offset)?;
        let wake_window = allow_stall_wake.then(|| {
            cached_window.unwrap_or_else(|| {
                let next_offset = registered_before.map_or(offset, |event| event.offset_micros);
                SourceWakeWindow::infer(offset, next_offset, remaining)
            })
        });
        if let Some(window) = wake_window {
            window.validate()?;
        }
        let predicted_deadline = offset.saturating_add(remaining);
        let deadline = wake_window.map_or(predicted_deadline, |window| {
            predicted_deadline.clamp(window.earliest_offset_micros, window.latest_offset_micros)
        });
        let earliest_stall_offset = wake_window.map(|window| window.earliest_offset_micros);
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
                earliest_stall_offset,
                case,
            },
        );
        if let Some(offset) = earliest_stall_offset {
            timers.stall_deadlines.insert((offset, key.1), key);
            if !timers.checking_stalls {
                timers.checking_stalls = true;
                tokio::spawn(Self::check_stalled_target_events(Arc::downgrade(self)));
            }
        }
        state.notify_source_timers();
        Ok(Some(SourceTimerWait {
            runtime: self.clone(),
            key,
            reached,
            stalled_for: None,
            registered_after,
            registered_before,
            wake_window,
        }))
    }

    pub fn source_timer_due(&self, sequence: u64) -> bool {
        let state = self.state.lock().expect("sequence runtime poisoned");
        state.scheduler.expected().is_some_and(|event| {
            event.sequence == sequence && state.scheduler.source_timers.gates(event)
        })
    }

    pub fn set_primary_response_case(&self, sequence: u64, case: Uuid) -> anyhow::Result<()> {
        let mut state = self.state.lock().expect("sequence runtime poisoned");
        anyhow::ensure!(
            state.scheduler.expected().is_some_and(|event| {
                event.sequence == sequence
                    && matches!(
                        event.kind,
                        EventKind::PrimaryResponseHeaders
                            | EventKind::PrimaryResponsePart
                            | EventKind::PrimaryResponseTrailers
                            | EventKind::PrimaryResponseEnd
                    )
            }),
            "primary response Case must be assigned at its own Source event"
        );
        state.scheduler.source_timers.primary_response_case = Some((sequence, case));
        Ok(())
    }

    // One sampler per fast Session with active waits. A dependency request or
    // primary response can depend on a timer nominally beyond the current event.
    async fn check_stalled_target_events(runtime: std::sync::Weak<Self>) {
        let mut observed = None;
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let Some(runtime) = runtime.upgrade() else {
                return;
            };
            let mut state = runtime.state.lock().expect("sequence runtime poisoned");
            let scheduler = &mut state.scheduler;
            if scheduler.source_timers.stall_deadlines.is_empty() {
                scheduler.source_timers.checking_stalls = false;
                return;
            }
            let head = scheduler.expected().filter(|event| {
                matches!(
                    event.kind,
                    EventKind::Request
                        | EventKind::PrimaryResponseHeaders
                        | EventKind::PrimaryResponsePart
                        | EventKind::PrimaryResponseTrailers
                        | EventKind::PrimaryResponseEnd
                ) && !scheduler.event_is_gated(*event)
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
            let timers = &mut scheduler.source_timers;
            let case = timers
                .primary_response_case
                .filter(|(sequence, _)| *sequence == head.sequence)
                .map(|(_, case)| case);
            let due: smallvec::SmallVec<[Key; 8]> = timers
                .stall_deadlines
                .range(..=(projected, u64::MAX))
                .filter_map(|(&(offset, _), &key)| {
                    let registration = &timers.waiting[&key];
                    if registration.case.is_some_and(|owner| Some(owner) != case) {
                        return None;
                    }
                    let remaining =
                        Duration::from_micros(offset.saturating_sub(head.offset_micros));
                    (now - registration.registered_at >= remaining).then_some(key)
                })
                .collect();
            let released = !due.is_empty();
            for key in due {
                if let Some(sender) = timers.remove(key).and_then(|r| r.send) {
                    let _ = sender.send((head, Some(elapsed)));
                }
            }
            if released {
                // A removed timer can make a pending request eligible for an early reply.
                let notifications = state.settle_timer_release();
                drop(state);
                runtime.notify(notifications);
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
        if state.scheduler.source_timers.remove(self.key).is_some() {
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
    async fn a_case_deadline_ignores_an_unrelated_stalled_response() {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        runtime
            .push_stream(
                vec![
                    driver(10, 1_000_000, EventKind::SessionSourceStart),
                    driver(20, 1_020_000, EventKind::PrimaryResponseHeaders),
                    driver(30, 1_030_000, EventKind::PrimaryResponseHeaders),
                ],
                true,
            )
            .unwrap();
        runtime.commit_driver(10).unwrap();
        let case = Uuid::new_v4();
        let mut timer = runtime
            .register_source_timer_for_case(Some(case), true, None, |_| Ok(200_000))
            .unwrap()
            .unwrap();

        runtime
            .set_primary_response_case(20, Uuid::new_v4())
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), timer.reached())
                .await
                .is_err()
        );

        runtime.commit_driver(20).unwrap();
        runtime.set_primary_response_case(30, case).unwrap();
        let wake = tokio::time::timeout(Duration::from_secs(1), timer.reached())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(wake.sequence, 30);
        assert!(timer.stalled_for().is_some());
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
            .register_source_timer(true, None, |_| Ok(51_000))
            .unwrap()
            .unwrap();
        let mut bounded = runtime
            .register_source_timer(false, None, |_| Ok(51_000))
            .unwrap()
            .unwrap();
        // A slow dispatch of a primary request cannot manufacture a timer wake.
        assert!(
            tokio::time::timeout(Duration::from_secs(5), free.reached())
                .await
                .is_err()
        );
        runtime.commit_driver(20).unwrap();
        let _pending = runtime.pending(128).unwrap();
        let request_changes = runtime.subscribe_requests();
        // The earlier stall cannot shorten this request's measured interval.
        assert!(
            tokio::time::timeout(Duration::from_millis(30), free.reached())
                .await
                .is_err()
        );
        let event = tokio::time::timeout(Duration::from_millis(100), free.reached())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(event.sequence, 30);
        assert!(free.stalled_for().unwrap() >= Duration::from_millis(40));
        assert!(request_changes.has_changed().unwrap());
        assert_eq!(runtime.progress().last_sequence, Some(20));
        assert!(
            tokio::time::timeout(Duration::from_secs(1), bounded.reached())
                .await
                .is_err()
        );
        // A new timer at the same stuck request has to wait its own remainder.
        let mut next = runtime
            .register_source_timer(true, None, |_| Ok(50_500))
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), next.reached())
                .await
                .is_err()
        );
        assert_eq!(next.reached().await.unwrap().sequence, 30);
        assert!(runtime.admit(30).is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn a_pending_primary_response_can_wake_a_timer_before_its_nominal_deadline() {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        let response = driver(20, 1_011_000, EventKind::PrimaryResponseHeaders);
        runtime
            .push_stream(
                vec![driver(10, 1_000_000, EventKind::PrimaryRequest), response],
                false,
            )
            .unwrap();
        runtime.commit_driver(10).unwrap();
        let mut timer = runtime
            .register_source_timer(true, None, |_| Ok(20_000))
            .unwrap()
            .unwrap();
        assert!(timer.deadline_micros() > response.source.offset_micros);

        let event = tokio::time::timeout(Duration::from_millis(100), timer.reached())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(event, response.source);
        assert_eq!(runtime.progress().last_sequence, Some(10));
        runtime.commit_driver(20).unwrap();
    }

    #[tokio::test]
    async fn timers_survive_refill_and_hold_shared_due_sequence_until_delivered_or_cancelled() {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        runtime
            .push_stream(vec![driver(1, 111, EventKind::SessionSourceStart)], false)
            .unwrap();
        runtime.commit_driver(1).unwrap();
        let mut first = runtime
            .register_source_timer(true, None, |_| Ok(5_000_000))
            .unwrap()
            .unwrap();
        let mut second = runtime
            .register_source_timer(true, None, |_| Ok(6_000_000))
            .unwrap()
            .unwrap();
        let cancelled = runtime
            .register_source_timer(true, None, |_| Ok(1))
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
            .register_source_timer(true, None, |_| Ok(u64::MAX))
            .unwrap()
            .unwrap();
        runtime
            .push_stream(vec![driver(4, 10_000_001, EventKind::SessionStop)], true)
            .unwrap();
        runtime.commit_driver(4).unwrap();
        assert!(never.reached().await.is_none());
        assert!(
            runtime
                .register_source_timer(true, None, |_| Ok(0))
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn inferred_window_uses_both_source_boundaries_and_keeps_the_predicted_wake() {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        runtime
            .push_stream(
                vec![
                    driver(1, 1_000_000, EventKind::SessionReady),
                    driver(2, 1_005_000, EventKind::PrimaryRequest),
                    driver(3, 1_099_999, EventKind::PrimaryRequest),
                    driver(4, 1_100_000, EventKind::PrimaryRequest),
                    driver(5, 1_115_001, EventKind::SessionStop),
                ],
                false,
            )
            .unwrap();
        runtime.commit_driver(1).unwrap();
        let mut timer = runtime
            .register_source_timer(true, None, |_| Ok(100_000))
            .unwrap()
            .unwrap();
        assert_eq!(
            timer.wake_window,
            Some(SourceWakeWindow {
                earliest_offset_micros: 1_090_000,
                latest_offset_micros: 1_115_000,
            })
        );
        let mut late = runtime
            .register_source_timer(true, timer.wake_window, |_| Ok(200_000))
            .unwrap()
            .unwrap();
        assert_eq!(late.deadline_micros(), 1_115_000);
        runtime.commit_driver(2).unwrap();
        runtime.commit_driver(3).unwrap();
        assert_eq!(timer.reached().await.unwrap().sequence, 4);
        assert!(runtime.commit_driver(4).is_err());
        drop(timer);
        runtime.commit_driver(4).unwrap();
        assert_eq!(late.reached().await.unwrap().sequence, 5);
        drop(late);
        runtime.commit_driver(5).unwrap();
    }
}
