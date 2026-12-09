//! Reserve a complete reply ahead of the streaming frontier. Only a real
//! wire receipt can retire its admission, output start and completion.
use anyhow::{Context, Result, ensure};
use std::collections::{HashSet, VecDeque};

use crate::{
    DeliveryTicket, EventKind, RecordedTimerGate, SequenceScheduler, SlotState, SourceEvent,
};

pub(crate) const MAX_EVENTS: usize = 4096;
pub(crate) const MAX_SOURCE_GAP_MICROS: u64 = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReplyOrder {
    IndependentRead,
    ConcurrentRead,
    StalledRead,
    StalledReadTail { parts: usize },
    ContiguousTail,
    Fifo,
}

impl ReplyOrder {
    fn streams_read_result(self) -> bool {
        self == Self::ConcurrentRead || self.is_stalled_read()
    }

    pub(crate) fn is_stalled_read(self) -> bool {
        matches!(self, Self::StalledRead | Self::StalledReadTail { .. })
    }
}

/// The Source events assigned to one early wire reply.
pub(crate) struct EarlyReply {
    pub(crate) head: SourceEvent,
    pub(crate) start: SourceEvent,
    pub(crate) receipt: SourceEvent,
    pub(crate) crossed: HashSet<u64>,
    // Streamed headers and rows precede the final start/receipt pair above.
    prefix: Vec<(SourceEvent, SourceEvent)>,
    slot: SlotState,
    order: ReplyOrder,
    pub(crate) timer_release_revision: Option<u64>,
}

#[derive(Debug)]
pub(crate) struct EarlyDelivery {
    pub(crate) first_start: u64,
    remaining: VecDeque<DeliveryTicket>,
}

impl EarlyDelivery {
    pub(crate) fn take_coflushed_tail(
        &mut self,
        parts: usize,
    ) -> Result<(VecDeque<DeliveryTicket>, DeliveryTicket)> {
        ensure!(
            parts > 0
                && self.remaining.len() == parts
                && self
                    .remaining
                    .back()
                    .is_some_and(|end| { end.receipt.kind == EventKind::ResponseEnd }),
            "co-flushed response does not match the reserved rows and end"
        );
        let end = self.remaining.pop_back().expect("reserved response end");
        Ok((std::mem::take(&mut self.remaining), end))
    }

    /// After the initial reservation, a newly registered timer still gates the
    /// next header, row or framing end on this wire.
    pub(crate) fn reserve_next(
        &mut self,
        head: SourceEvent,
        timers: &crate::runtime::SourceTimers,
    ) -> Option<DeliveryTicket> {
        let next = self.remaining.front()?;
        let gated = if head.sequence == next.id {
            // The ordinary frontier can authorize this write immediately. A
            // timer at its later receipt gates retirement there.
            timers.gates(head)
        } else {
            timers.gates_window(head.sequence, next.receipt)
        };
        if gated {
            return None;
        }
        self.remaining.pop_front()
    }
}

impl EarlyReply {
    pub(crate) fn first_start(&self) -> SourceEvent {
        self.prefix.first().map_or(self.start, |&(start, _)| start)
    }

    pub(crate) fn is_stalled_read(&self) -> bool {
        self.order.is_stalled_read()
    }

    fn covers_frontier(&self, sequence: u64) -> bool {
        if self.order != ReplyOrder::Fifo {
            return sequence == self.head.sequence;
        }
        // A FIFO prefix was authorized by a real match on this wire. As other
        // wires advance, the remaining events are a suffix of the checked span.
        // Once our own request or output is current, ordinary delivery owns it.
        let ordered_event = if self.slot == SlotState::Available {
            self.receipt.dependency_sequence
        } else {
            self.start.sequence
        };
        (self.head.sequence..ordered_event).contains(&sequence)
    }
}

impl SequenceScheduler {
    pub(crate) fn plan_contiguous_tail(&self, dependency: u64, parts: usize) -> Option<EarlyReply> {
        if self.failed
            || parts == 0
            || parts >= MAX_EVENTS / 2
            || self.early_replies.contains_key(&dependency)
        {
            return None;
        }
        let slot = self.slot_status(dependency)?;
        if !matches!(slot, SlotState::Admitted | SlotState::Delivering) {
            return None;
        }
        let pair_at = |offset, kind: EventKind| {
            let start = self.event_at(self.cursor + offset)?;
            let receipt = self.event_at(self.cursor + offset + 1)?;
            (start.source.kind == kind
                && start.source.dependency_sequence == dependency
                && receipt.source.kind == kind.delivered()
                && receipt.source.dependency_sequence == dependency
                && receipt.receipt_start == Some(start.source.sequence)
                && !self.pending_delivery.contains_key(&start.source.sequence)
                && !self.event_is_gated(start.source)
                && !self.event_is_gated(receipt.source))
            .then_some((start.source, receipt.source))
        };
        let (start, receipt) = pair_at(parts * 2, EventKind::ResponseEndStarted)?;
        let prefix = (0..parts)
            .map(|index| pair_at(index * 2, EventKind::ResponsePartStarted))
            .collect::<Option<Vec<_>>>()?;
        Some(EarlyReply {
            head: prefix[0].0,
            start,
            receipt,
            crossed: HashSet::new(),
            prefix,
            slot,
            order: ReplyOrder::ContiguousTail,
            timer_release_revision: None,
        })
    }

    pub(crate) fn plan_early_reply(
        &self,
        dependency: u64,
        order: ReplyOrder,
    ) -> Option<EarlyReply> {
        let head = self.expected()?;
        if self.failed
            || head.dependency_sequence == dependency
            || self.early_replies.contains_key(&dependency)
        {
            return None;
        }
        let tail_parts = match order {
            ReplyOrder::StalledReadTail { parts } => Some(parts),
            _ => None,
        };
        let primary_response_wait = order.is_stalled_read() && head.kind.is_primary_response();
        let slot = self.slot_status(dependency)?;
        let mut admitted = match slot {
            SlotState::Available
                if tail_parts.is_none()
                    && (order == ReplyOrder::Fifo
                        || head.kind == EventKind::Request
                        || primary_response_wait)
                    && head.sequence < dependency =>
            {
                false
            }
            SlotState::Admitted | SlotState::Delivering
                if (slot == SlotState::Admitted || tail_parts.is_some())
                    && head.sequence > dependency
                    && (!order.streams_read_result()
                        || head.kind == EventKind::Request
                        || primary_response_wait) =>
            {
                true
            }
            _ => return None,
        };
        let mut start = None;
        let mut prefix = Vec::new();
        let mut crossed = HashSet::new();
        let mut crossed_request = false;
        for offset in 0..MAX_EVENTS {
            let Some(entry) = self.event_at(self.cursor + offset) else {
                tracing::trace!(
                    head = head.sequence,
                    dependency,
                    offset,
                    "early reply awaits Source output"
                );
                return None;
            };
            let event = entry.source;
            // The other request may need this reply before it can reach its checkpoint.
            let gated = if order.is_stalled_read()
                && event.kind == EventKind::Request
                && event.dependency_sequence != dependency
            {
                self.source_timers.gates(event)
            } else if event.kind == EventKind::TimerAnchor
                && matches!(
                    order,
                    ReplyOrder::IndependentRead
                        | ReplyOrder::ConcurrentRead
                        | ReplyOrder::StalledRead
                        | ReplyOrder::StalledReadTail { .. }
                )
            {
                // A registration establishes a wait without releasing application work.
                // The read may flush early and still retire behind the registration.
                self.event_gates.contains(&event.sequence)
                    || self.source_timers.gates(event)
                    || self.recorded_timer_gates.get(&event.sequence)
                        == Some(&RecordedTimerGate::Terminal)
            } else {
                self.event_is_gated(event)
            };
            if event.offset_micros - head.offset_micros > MAX_SOURCE_GAP_MICROS || gated {
                tracing::debug!(
                    head = head.sequence,
                    dependency,
                    barrier = event.sequence,
                    "early reply reached a time limit or event gate"
                );
                return None;
            }
            if event.kind == EventKind::TimerAnchor {
                continue;
            }
            if event.dependency_sequence == dependency {
                // Earlier rows may be flushed on the wire while their receipts
                // still wait on the far side of the blocked Source request.
                if tail_parts.is_some()
                    && matches!(
                        event.kind,
                        EventKind::ResponseHeaders | EventKind::ResponsePart
                    )
                    && entry
                        .receipt_start
                        .and_then(|start| self.pending_delivery.get(&start))
                        .is_some_and(|(ticket, flushed)| {
                            *flushed
                                && ticket.receipt.dependency_sequence == dependency
                                && ticket.receipt.kind == event.kind
                        })
                {
                    continue;
                }
                let stream_start = if prefix.is_empty() && tail_parts.is_none() {
                    EventKind::ResponseHeadersStarted
                } else {
                    EventKind::ResponsePartStarted
                };
                match event.kind {
                    EventKind::Request if !admitted => admitted = true,
                    kind if order.streams_read_result()
                        && kind == stream_start
                        && admitted
                        && start.is_none() =>
                    {
                        start = Some(event);
                    }
                    EventKind::ResponseHeaders | EventKind::ResponsePart
                        if order.streams_read_result() =>
                    {
                        let started = start.take()?;
                        if started.kind.delivered() != event.kind
                            || entry.receipt_start != Some(started.sequence)
                        {
                            return None;
                        }
                        prefix.push((started, event));
                    }
                    EventKind::ResponseEndStarted if admitted && start.is_none() => {
                        start = Some(event);
                    }
                    EventKind::ResponseEnd => {
                        let start = start?;
                        return (start.kind == EventKind::ResponseEndStarted
                            && entry.receipt_start == Some(start.sequence)
                            && tail_parts.is_none_or(|parts| parts > 0 && prefix.len() == parts)
                            && (order == ReplyOrder::Fifo
                                || slot == SlotState::Available
                                || crossed_request
                                || primary_response_wait))
                            .then_some(EarlyReply {
                                head,
                                start,
                                receipt: event,
                                crossed,
                                prefix,
                                slot,
                                order,
                                timer_release_revision: None,
                            });
                    }
                    _ => return None,
                }
                continue;
            }
            // Two physical connections can still serve sequential operations.
            // The second request must have begun while the first was in flight.
            if order == ReplyOrder::ConcurrentRead
                && !admitted
                && event.dependency_sequence == head.dependency_sequence
                && event.kind.is_terminal()
            {
                return None;
            }
            // The driver still starts these requests and verifies their outputs
            // at the Source frontier. Only the reserved exchange can reply early.
            if event.kind == EventKind::PrimaryRequest || event.kind.is_primary_response() {
                continue;
            }
            if !matches!(
                event.kind,
                EventKind::Request
                    | EventKind::Message
                    | EventKind::ResponseHeadersStarted
                    | EventKind::ResponseHeaders
                    | EventKind::ResponsePartStarted
                    | EventKind::ResponsePart
                    | EventKind::ResponseEndStarted
                    | EventKind::ResponseEnd
            ) {
                tracing::debug!(head = head.sequence, dependency, barrier = event.sequence, kind = ?event.kind, "early reply reached an ordered event");
                return None;
            }
            crossed_request |= event.kind == EventKind::Request;
            if matches!(
                order,
                ReplyOrder::IndependentRead | ReplyOrder::ConcurrentRead
            ) {
                crossed.insert(event.dependency_sequence);
            }
        }
        tracing::debug!(
            head = head.sequence,
            dependency,
            "early reply reached the event limit"
        );
        None
    }

    pub(crate) fn reserve_early_reply(
        &mut self,
        plan: EarlyReply,
    ) -> Result<Option<DeliveryTicket>> {
        let dependency = plan.receipt.dependency_sequence;
        ensure!(!self.failed, "Replay sequence has failed");
        let Some(head) = self
            .expected()
            .filter(|head| plan.covers_frontier(head.sequence))
        else {
            return Ok(None);
        };
        // A Target timer can register after the immutable span was checked.
        if self.slot_status(dependency) != Some(plan.slot)
            || self.source_timers.gates_window(head.sequence, plan.receipt)
        {
            return Ok(None);
        }
        if plan.head.sequence != head.sequence {
            tracing::debug!(
                preview = plan.head.sequence,
                head = head.sequence,
                dependency,
                "reserve FIFO reply after Source progress"
            );
        }
        let count = u64::try_from(plan.prefix.len())? + 1;
        let previous = self.generation;
        self.generation = previous
            .checked_add(count)
            .context("delivery generation exhausted")?;
        let mut tickets = plan
            .prefix
            .into_iter()
            .chain([(plan.start, plan.receipt)])
            .enumerate()
            .map(|(offset, (start, receipt))| {
                let ticket = DeliveryTicket {
                    id: start.sequence,
                    receipt,
                    generation: previous + offset as u64 + 1,
                };
                self.pending_delivery.insert(ticket.id, (ticket, false));
                ticket
            });
        let ticket = tickets.next().expect("early reply has a terminal boundary");
        let remaining = tickets.collect();
        self.early_replies.insert(
            dependency,
            EarlyDelivery {
                first_start: ticket.id,
                remaining,
            },
        );
        self.set_slot(dependency, SlotState::Delivering);
        Ok(Some(ticket))
    }
}
