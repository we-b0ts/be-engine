//! Ordered schedule entries and active slots for whole-session Replay.
use std::collections::{HashMap, VecDeque};

use anyhow::{Result, ensure};

use crate::{EventKind, SequenceScheduler, SlotState, SourceEvent};

#[derive(Debug, Clone, Copy)]
pub struct StreamEvent {
    pub source: SourceEvent,
    /// The earlier start of a separately recorded delivery receipt.
    pub receipt_start: Option<u64>,
}

#[derive(Clone, Copy)]
pub(crate) struct ScheduledEvent {
    pub(crate) source: SourceEvent,
    pub(crate) receipt_start: Option<u64>,
    // Frozen plans additionally provide the exact receipt Source event to a
    // wire writer. Streaming reserves a stable start identity immediately.
    pub(crate) receipt: Option<SourceEvent>,
}

impl ScheduledEvent {
    pub(crate) fn delivery_id(self) -> u64 {
        self.receipt_start.unwrap_or(self.source.sequence)
    }
}

pub(crate) struct RequestWindow {
    pub(crate) end: usize,
    pub(crate) refilling: bool,
}

#[derive(Debug, Default)]
pub(crate) struct StreamWindow {
    events: VecDeque<StreamEvent>,
    previous: Option<SourceEvent>,
    appended: Option<SourceEvent>,
    stop_sequence: Option<u64>,
    total: Option<usize>,
    slots: HashMap<u64, StreamSlot>,
    output_starts: HashMap<u64, SourceEvent>,
    open: usize,
}

#[derive(Debug)]
struct StreamSlot {
    status: SlotState,
    terminal: Option<u64>,
    open_outputs: usize,
}

impl StreamWindow {
    pub(crate) fn previous(&self) -> Option<SourceEvent> {
        self.previous
    }

    fn push(&mut self, entry: StreamEvent, recorded_timer: bool) -> Result<()> {
        let source = entry.source;
        ensure!(
            source.sequence != 0
                && self.appended.is_none_or(|last| {
                    last.sequence < source.sequence && last.offset_micros <= source.offset_micros
                }),
            "unordered Session Source sequence {}",
            source.sequence
        );
        if let Some(start) = entry.receipt_start {
            ensure!(
                self.output_starts.get(&start).is_some_and(|output| {
                    output.dependency_sequence == source.dependency_sequence
                        && output.kind.delivered() == source.kind
                }),
                "Source receipt at sequence {} disagrees with its output start",
                source.sequence
            );
        }
        let dependency = source.dependency_sequence;
        if source.kind.is_session_driver_event() || source.kind == EventKind::TimerAnchor {
            ensure!(dependency == 0, "Source control event owns a dependency");
        } else if source.kind.is_admission() {
            ensure!(
                dependency == source.sequence && !self.slots.contains_key(&dependency),
                "invalid Source dependency admission at sequence {}",
                source.sequence
            );
            self.slots.insert(
                dependency,
                StreamSlot {
                    status: SlotState::Available,
                    terminal: None,
                    open_outputs: 0,
                },
            );
            self.open += 1;
        } else {
            let slot = self
                .slots
                .get_mut(&dependency)
                .filter(|slot| slot.terminal.is_none())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "Source response has no open request at sequence {}",
                        source.sequence
                    )
                })?;
            let open_outputs = slot.open_outputs + usize::from(source.kind.is_started());
            let open_outputs = open_outputs
                .checked_sub(usize::from(entry.receipt_start.is_some()))
                .ok_or_else(|| anyhow::anyhow!("Source output receipt has no admitted start"))?;
            if source.kind.is_terminal() {
                ensure!(
                    open_outputs == 0,
                    "Source dependency terminated with outstanding outputs"
                );
                self.open -= 1;
                slot.terminal = Some(source.sequence);
            }
            slot.open_outputs = open_outputs;
            if source.kind.is_started() {
                self.output_starts.insert(source.sequence, source);
            } else if let Some(start) = entry.receipt_start {
                self.output_starts.remove(&start);
            }
        }
        self.appended = Some(source);
        if self.stop_sequence.is_none()
            || source.kind == crate::EventKind::SessionSourceExit
            || recorded_timer
        {
            self.events.push_back(entry);
        } else if source.kind.is_terminal()
            && self.stop_sequence.is_some_and(|stop| dependency > stop)
        {
            self.slots.remove(&dependency);
        }
        if source.kind == crate::EventKind::SessionStop {
            self.stop_sequence.get_or_insert(source.sequence);
        }
        Ok(())
    }
}

impl SequenceScheduler {
    pub(crate) fn streaming(plan: std::sync::Arc<crate::SequencePlan>) -> Self {
        let mut scheduler = Self::new(plan);
        scheduler.stream = Some(StreamWindow::default());
        scheduler
    }

    pub(crate) fn push_stream(&mut self, entries: Vec<StreamEvent>, finished: bool) -> Result<()> {
        let result = (|| {
            let stream = self.stream.as_mut().expect("streaming Session scheduler");
            ensure!(
                stream.total.is_none() && !self.failed,
                "Session schedule has ended"
            );
            for entry in entries {
                let recorded_timer = entry.source.kind == EventKind::TimerAnchor
                    && self
                        .recorded_timer_gates
                        .contains_key(&entry.source.sequence);
                stream.push(entry, recorded_timer)?;
            }
            if finished {
                ensure!(
                    stream.open == 0 && stream.output_starts.is_empty(),
                    "Session schedule is missing a dependency terminal or output receipt"
                );
                stream.total = Some(self.cursor + stream.events.len());
            }
            Ok(())
        })();
        self.drain_receipts();
        result
    }

    pub(crate) fn request_window_end(&self, head: u64, last_offset: u64) -> Option<RequestWindow> {
        let first = self.stream.as_ref()?.events.front()?.source;
        if first.sequence != head || first.kind != EventKind::Request {
            return None;
        }
        self.buffered_window_end(last_offset)
    }

    fn buffered_window_end(&self, last_offset: u64) -> Option<RequestWindow> {
        let events = &self.stream.as_ref()?.events;
        let end = events.partition_point(|event| event.source.offset_micros <= last_offset);
        Some(RequestWindow {
            end: events
                .get(end.checked_sub(1)?)?
                .source
                .sequence
                .try_into()
                .ok()?,
            refilling: end == events.len()
                && self.total().is_none()
                && end < crate::early_reply::MAX_EVENTS,
        })
    }

    /// A request can overlap this head only until its recorded terminal.
    pub(crate) fn overlapping_request_window(&self, head: SourceEvent) -> Option<RequestWindow> {
        if head.kind != EventKind::Request {
            return None;
        }
        let stream = self.stream.as_ref()?;
        let mut window = self.early_read_window(head)?;
        if let Some(terminal) = stream.slots.get(&head.dependency_sequence)?.terminal {
            window.end = window.end.min(usize::try_from(terminal).ok()?);
            window.refilling = false;
        }
        Some(window)
    }

    pub(crate) fn early_read_window(&self, head: SourceEvent) -> Option<RequestWindow> {
        let stream = self.stream.as_ref()?;
        if stream.events.front()?.source != head {
            return None;
        }
        let time_limit = head
            .offset_micros
            .saturating_add(crate::early_reply::MAX_SOURCE_GAP_MICROS);
        let mut window = self.buffered_window_end(time_limit)?;
        if let Some(limit) = stream.events.get(crate::early_reply::MAX_EVENTS - 1) {
            window.end = window.end.min(usize::try_from(limit.source.sequence).ok()?);
            window.refilling = false;
        }
        Some(window)
    }

    pub(crate) fn event_at(&self, cursor: usize) -> Option<ScheduledEvent> {
        if let Some(stream) = &self.stream {
            let event = stream.events.get(cursor.checked_sub(self.cursor)?)?;
            return Some(ScheduledEvent {
                source: event.source,
                receipt_start: event.receipt_start,
                receipt: None,
            });
        }
        let event = self.plan.events.get(cursor)?;
        Some(ScheduledEvent {
            source: event.source,
            receipt_start: event.receipt_start,
            receipt: if event.source.kind.is_started() {
                // A matching receipt beyond Stop is absent from a Session plan.
                self.plan
                    .events
                    .get(event.receipt_cursor)
                    .map(|entry| entry.source)
                    .filter(|receipt| {
                        receipt.dependency_sequence == event.source.dependency_sequence
                    })
            } else {
                None
            },
        })
    }

    pub(crate) fn slot_status(&self, dependency: u64) -> Option<SlotState> {
        if let Some(stream) = &self.stream {
            if stream.stop_sequence.is_some_and(|stop| dependency > stop) {
                return None;
            }
            return stream.slots.get(&dependency).map(|slot| slot.status);
        }
        self.plan
            .slots
            .get(&dependency)
            .map(|slot| self.slots[*slot])
    }

    pub(crate) fn set_slot(&mut self, dependency: u64, status: SlotState) {
        if let Some(stream) = &mut self.stream {
            if status == SlotState::Consumed {
                stream.slots.remove(&dependency);
            } else {
                stream
                    .slots
                    .get_mut(&dependency)
                    .expect("active Session slot")
                    .status = status;
            }
        } else {
            self.slots[self.plan.slots[&dependency]] = status;
        }
    }

    pub(crate) fn advance(&mut self) {
        if let Some(stream) = &mut self.stream {
            stream.previous = Some(
                stream
                    .events
                    .pop_front()
                    .expect("active Session event")
                    .source,
            );
        }
        self.cursor += 1;
    }

    pub(crate) fn total(&self) -> Option<usize> {
        self.stream
            .as_ref()
            .map_or_else(|| Some(self.plan.event_count()), |stream| stream.total)
    }

    pub(crate) fn buffered(&self) -> usize {
        self.stream.as_ref().map_or_else(
            || self.plan.event_count() - self.cursor,
            |stream| stream.events.len(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EventKind, SequenceRuntime};
    use tokio::time::{Duration, Instant};

    fn event(sequence: u64, dependency_sequence: u64, kind: EventKind) -> StreamEvent {
        StreamEvent {
            source: SourceEvent {
                sequence,
                dependency_sequence,
                kind,
                offset_micros: sequence,
            },
            receipt_start: None,
        }
    }

    #[test]
    fn timer_anchor_holds_the_frontier_without_owning_a_dependency() -> Result<()> {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        runtime.push_stream(
            vec![
                event(1, 0, EventKind::SessionReady),
                event(2, 0, EventKind::TimerAnchor),
                event(3, 0, EventKind::SessionStop),
            ],
            true,
        )?;
        let timer = runtime.hold_learned_timer(2).unwrap();
        runtime.commit_driver(1)?;
        assert_eq!(
            runtime.expected(),
            Some(event(2, 0, EventKind::TimerAnchor).source)
        );
        assert!(runtime.wait_for_frontier(2).is_none());
        assert!(!runtime.contains(2));
        assert!(runtime.commit_driver(2).is_err());

        drop(timer);
        assert_eq!(runtime.progress().last_sequence, Some(2));
        runtime.commit_driver(3)?;
        assert!(runtime.complete());
        Ok(())
    }

    #[tokio::test]
    async fn streaming_output_can_finish_before_its_receipt_enters_the_window() -> Result<()> {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        let request = event(1, 1, EventKind::Request);
        let start = event(2, 1, EventKind::ResponseEndStarted);
        let ready = event(3, 0, EventKind::SessionReady);
        runtime.push_stream(vec![request, start, ready], false)?;
        let claim = runtime.admit(1)?;
        claim
            .wait_delivery(Instant::now() + Duration::from_secs(1))
            .await?;
        assert_eq!(claim.reserved_kind(), Some(EventKind::ResponseEnd));
        claim.publish()?;
        assert_eq!(runtime.progress().matched, 2);
        assert_eq!(runtime.progress().total, None);
        assert!(!claim.complete());
        runtime.commit_driver(3)?;
        assert!(!runtime.complete());
        let frontier = runtime
            .wait_for_frontier(99)
            .expect("empty schedule may still advance");
        let mut receipt = event(99, 1, EventKind::ResponseEnd);
        receipt.receipt_start = Some(2);
        runtime.push_stream(vec![receipt], true)?;
        frontier.changed().await;
        assert_eq!(runtime.progress().matched, 4);
        assert_eq!(runtime.progress().total, Some(4));
        assert!(runtime.complete());
        assert!(claim.complete());
        assert!(!runtime.contains(1));
        Ok(())
    }

    #[tokio::test]
    async fn stop_ends_business_acceptance_even_for_an_admitted_dependency() -> Result<()> {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), [5, 6]);
        runtime.push_stream(
            vec![
                event(1, 1, EventKind::Request),
                event(2, 0, EventKind::SessionStop),
            ],
            false,
        )?;
        let claim = runtime.admit(1)?;
        runtime.commit_driver(2)?;
        assert!(runtime.session_stopped());
        assert!(claim.wait_ordered_delivery().await.is_err());
        drop(claim);
        assert!(!runtime.failed());
        runtime.push_stream(
            vec![
                event(3, 3, EventKind::Message),
                event(4, 1, EventKind::ResponseEnd),
                event(5, 3, EventKind::ResponseEnd),
                event(6, 0, EventKind::SessionSourceExit),
            ],
            true,
        )?;
        assert_eq!(runtime.progress().total, Some(3));
        assert!(!runtime.event_is_gated(6));
        runtime.commit_driver(6)?;
        assert!(runtime.complete());
        Ok(())
    }

    #[test]
    fn malformed_shutdown_tail_still_fails_schedule_validation() -> Result<()> {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        runtime.push_stream(vec![event(1, 0, EventKind::SessionStop)], false)?;
        runtime.commit_driver(1)?;
        let error = runtime
            .push_stream(vec![event(2, 2, EventKind::Request)], true)
            .unwrap_err();
        assert!(error.to_string().contains("missing a dependency terminal"));
        Ok(())
    }

    #[tokio::test]
    async fn a_bad_appended_row_releases_the_valid_prefix_to_the_driver() -> Result<()> {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        let mut changed = runtime.subscribe();
        let ready = event(3, 0, EventKind::SessionReady);
        let invalid = event(4, 1, EventKind::ResponseEnd);
        assert!(runtime.push_stream(vec![ready, invalid], false).is_err());
        assert!(changed.has_changed()?);
        changed.borrow_and_update();
        assert_eq!(runtime.expected(), Some(ready.source));
        runtime.commit_driver(3)?;
        assert!(!runtime.complete());
        assert!(runtime.expected().is_none());
        Ok(())
    }
}
