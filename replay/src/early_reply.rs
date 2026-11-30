//! Reserve a complete reply ahead of the streaming frontier. Only a real
//! wire receipt can retire its admission, output start and completion.
use anyhow::{Context, Result, ensure};
use smallvec::SmallVec;

use crate::{DeliveryTicket, EventKind, SequenceScheduler, SlotState, SourceEvent};

const MAX_EVENTS: usize = 64;
const MAX_SOURCE_GAP_MICROS: u64 = 100_000;

/// A proof about one immutable buffered span at a particular frontier.
pub(crate) struct EarlyReply {
    pub(crate) head: u64,
    pub(crate) start: SourceEvent,
    pub(crate) receipt: SourceEvent,
    pub(crate) crossed: SmallVec<[u64; 16]>,
}

impl SequenceScheduler {
    pub(crate) fn plan_early_reply(&self, dependency: u64) -> Option<EarlyReply> {
        let head = self.expected()?;
        if self.failed
            || head.kind != EventKind::Request
            || head.sequence >= dependency
            || self.slot_status(dependency) != Some(SlotState::Available)
        {
            return None;
        }
        let mut admitted = false;
        let mut start = None;
        let mut crossed = SmallVec::new();
        for offset in 0..MAX_EVENTS {
            let entry = self.event_at(self.cursor + offset)?;
            let event = entry.source;
            if event.offset_micros - head.offset_micros > MAX_SOURCE_GAP_MICROS
                || self.event_is_gated(event.sequence)
            {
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
                        return (entry.receipt_start == Some(start.sequence)).then_some(
                            EarlyReply {
                                head: head.sequence,
                                start,
                                receipt: event,
                                crossed,
                            },
                        );
                    }
                    _ => return None,
                }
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
                return None;
            }
            let earlier = event.dependency_sequence;
            if !crossed.contains(&earlier) {
                crossed.push(earlier);
            }
        }
        None
    }

    pub(crate) fn reserve_early_reply(&mut self, plan: EarlyReply) -> Result<DeliveryTicket> {
        let dependency = plan.receipt.dependency_sequence;
        ensure!(
            !self.failed
                && self
                    .expected()
                    .is_some_and(|head| head.sequence == plan.head)
                && self.slot_status(dependency) == Some(SlotState::Available),
            "early response no longer has its proven Source window"
        );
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
        Ok(ticket)
    }
}
