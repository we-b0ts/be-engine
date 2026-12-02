//! Reserve a complete reply ahead of the streaming frontier. Only a real
//! wire receipt can retire its admission, output start and completion.
use anyhow::{Context, Result, ensure};
use std::collections::HashSet;

use crate::{DeliveryTicket, EventKind, SequenceScheduler, SlotState, SourceEvent};

pub(crate) const MAX_EVENTS: usize = 4096;
pub(crate) const MAX_SOURCE_GAP_MICROS: u64 = 1_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplyOrder {
    IndependentRead,
    Fifo,
}

/// A proof about one immutable buffered span, checked before a wire reservation.
pub(crate) struct EarlyReply {
    pub(crate) head: u64,
    pub(crate) start: SourceEvent,
    pub(crate) receipt: SourceEvent,
    pub(crate) crossed: HashSet<u64>,
    slot: SlotState,
    order: ReplyOrder,
}

impl EarlyReply {
    fn covers_frontier(&self, sequence: u64) -> bool {
        if self.order == ReplyOrder::IndependentRead {
            return sequence == self.head;
        }
        // A FIFO prefix was authorized by a real match on this wire. As other
        // wires advance, the remaining events are a suffix of the checked span.
        // Once our own request or output is current, ordinary delivery owns it.
        let ordered_event = if self.slot == SlotState::Available {
            self.receipt.dependency_sequence
        } else {
            self.start.sequence
        };
        (self.head..ordered_event).contains(&sequence)
    }
}

impl SequenceScheduler {
    pub(crate) fn plan_early_reply(
        &self,
        dependency: u64,
        order: ReplyOrder,
    ) -> Option<EarlyReply> {
        let head = self.expected()?;
        if self.failed || head.dependency_sequence == dependency {
            return None;
        }
        let slot = self.slot_status(dependency)?;
        let mut admitted = match slot {
            SlotState::Available
                if (order == ReplyOrder::Fifo || head.kind == EventKind::Request)
                    && head.sequence < dependency =>
            {
                false
            }
            SlotState::Admitted if head.sequence > dependency => true,
            _ => return None,
        };
        let mut start = None;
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
            if event.offset_micros - head.offset_micros > MAX_SOURCE_GAP_MICROS
                || self.event_is_gated(event)
            {
                tracing::debug!(
                    head = head.sequence,
                    dependency,
                    barrier = event.sequence,
                    "early reply reached a time limit or event gate"
                );
                return None;
            }
            if event.dependency_sequence == dependency {
                match event.kind {
                    EventKind::Request if !admitted => admitted = true,
                    EventKind::ResponseEndStarted if admitted && start.is_none() => {
                        start = Some(event);
                    }
                    EventKind::ResponseEnd => {
                        let start = start?;
                        return (entry.receipt_start == Some(start.sequence)
                            && (order == ReplyOrder::Fifo
                                || slot == SlotState::Available
                                || crossed_request))
                            .then_some(EarlyReply {
                                head: head.sequence,
                                start,
                                receipt: event,
                                crossed,
                                slot,
                                order,
                            });
                    }
                    _ => return None,
                }
                continue;
            }
            // The driver still starts these requests and verifies their outputs
            // at the Source frontier. Only the reserved exchange can reply early.
            if matches!(
                event.kind,
                EventKind::PrimaryRequest
                    | EventKind::PrimaryResponseHeaders
                    | EventKind::PrimaryResponsePart
                    | EventKind::PrimaryResponseTrailers
                    | EventKind::PrimaryResponseEnd
            ) {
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
            if order == ReplyOrder::IndependentRead {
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
        if plan.head != head.sequence {
            tracing::debug!(
                preview = plan.head,
                head = head.sequence,
                dependency,
                "reserve FIFO reply after Source progress"
            );
        }
        self.generation = self
            .generation
            .checked_add(1)
            .context("delivery generation exhausted")?;
        let ticket = DeliveryTicket {
            id: plan.start.sequence,
            receipt: plan.receipt,
            generation: self.generation,
        };
        self.pending_delivery.insert(ticket.id, (ticket, false));
        self.early_replies.insert(dependency, ticket);
        self.set_slot(dependency, SlotState::Delivering);
        Ok(Some(ticket))
    }
}
