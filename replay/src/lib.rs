//! Prepared event order and finite delivery transactions, independent of protocols.
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};

pub mod fifo;
pub mod index;
pub mod output;
pub mod preparation;
pub mod report;
pub mod request;
pub mod request_wait;
pub mod rules;
mod scope;
pub use scope::ReplaySource;
mod startup;
pub use startup::StartupCounts;
mod status;
pub use status::ReplayExchangeStatus;
mod sequence_binding;
pub use sequence_binding::SequenceBinding;
mod waiting;
pub use waiting::{WaitOutcome, WaitRegistration};
mod request_order;
pub use request_order::RequestOrder;
mod admission;
pub use admission::{Barrier, ClaimKind, ClaimTicket, DeliveryGuard, Finish, Lifecycle};

mod catalog;
pub use catalog::{SequenceCatalog, SessionPlanEvent};
mod runtime;
pub use runtime::{
    FrontierWait, LearnedTimerGate, MessageBatch, PendingRequest, PublishedMessageBatch,
    SequenceClaim, SequenceProgress, SequenceRuntime, SourceTimerWait, SourceWakeWindow,
};
mod stream;
pub use stream::StreamEvent;
use stream::StreamWindow;
mod early_reply;
mod ingress;
pub use ingress::AdmissionQueue;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordedTimerGate {
    Registration,
    ProcessWake,
    Terminal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Request,
    Message,
    ResponseHeaders,
    ResponsePart,
    ResponseEnd,
    ClientTermination,
    ServerTermination,
    NoResponse,
    TargetStop,
    ResponseHeadersStarted,
    ResponsePartStarted,
    ResponseEndStarted,
    ClientTerminationStarted,
    ServerTerminationStarted,
    NoResponseStarted,
    TargetStopStarted,
    /// Source clock position retained for a timer on an excluded dependency event.
    TimerAnchor,
    SessionSourceStart,
    SessionScheduler,
    SessionReady,
    SessionStop,
    SessionSourceExit,
    PrimaryRequest,
    PrimaryResponseHeaders,
    PrimaryResponsePart,
    PrimaryResponseTrailers,
    PrimaryResponseEnd,
    PrimaryCancel,
}

impl EventKind {
    pub fn is_session_driver_event(self) -> bool {
        self.is_primary_response()
            || matches!(
                self,
                Self::SessionSourceStart
                    | Self::SessionScheduler
                    | Self::SessionReady
                    | Self::SessionStop
                    | Self::SessionSourceExit
                    | Self::PrimaryRequest
                    | Self::PrimaryCancel
            )
    }

    pub(crate) fn is_primary_response(self) -> bool {
        matches!(
            self,
            Self::PrimaryResponseHeaders
                | Self::PrimaryResponsePart
                | Self::PrimaryResponseTrailers
                | Self::PrimaryResponseEnd
        )
    }

    fn is_scheduled_driver_input(self) -> bool {
        matches!(
            self,
            Self::PrimaryRequest | Self::PrimaryCancel | Self::SessionStop
        )
    }

    fn is_admission(self) -> bool {
        matches!(self, Self::Request | Self::Message)
    }
    fn started(self) -> Self {
        match self {
            Self::ResponseHeaders => Self::ResponseHeadersStarted,
            Self::ResponsePart => Self::ResponsePartStarted,
            Self::ResponseEnd => Self::ResponseEndStarted,
            Self::ClientTermination => Self::ClientTerminationStarted,
            Self::ServerTermination => Self::ServerTerminationStarted,
            Self::NoResponse => Self::NoResponseStarted,
            Self::TargetStop => Self::TargetStopStarted,
            kind => kind,
        }
    }
    fn delivered(self) -> Self {
        match self {
            Self::ResponseHeadersStarted => Self::ResponseHeaders,
            Self::ResponsePartStarted => Self::ResponsePart,
            Self::ResponseEndStarted => Self::ResponseEnd,
            Self::ClientTerminationStarted => Self::ClientTermination,
            Self::ServerTerminationStarted => Self::ServerTermination,
            Self::NoResponseStarted => Self::NoResponse,
            Self::TargetStopStarted => Self::TargetStop,
            kind => kind,
        }
    }
    fn is_started(self) -> bool {
        self != self.delivered()
    }
    fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::ResponseEnd
                | Self::ClientTermination
                | Self::ServerTermination
                | Self::NoResponse
                | Self::TargetStop
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceEvent {
    pub sequence: u64,
    pub dependency_sequence: u64,
    pub offset_micros: u64,
    pub kind: EventKind,
}

#[derive(Debug, Clone, Copy)]
struct PreparedEvent {
    source: SourceEvent,
    receipt_cursor: usize,
    receipt_start: Option<u64>,
}

/// Compiled once for a frozen scope. Live execution only indexes the cursor
/// and dense slot state; it never scans unrelated Source dependencies.
#[derive(Debug)]
pub struct SequencePlan {
    events: Box<[PreparedEvent]>,
    slots: HashMap<u64, usize>,
}

impl SequencePlan {
    pub fn compile(events: impl IntoIterator<Item = SourceEvent>) -> Result<Arc<Self>> {
        let mut prepared: Vec<PreparedEvent> = Vec::new();
        let mut slots = HashMap::new();
        let mut complete = Vec::new();
        let mut open = Vec::<VecDeque<usize>>::new();
        let mut previous = 0;
        for source in events {
            ensure!(
                source.sequence > previous,
                "Source event order is not strictly increasing"
            );
            previous = source.sequence;
            if source.kind.is_session_driver_event() || source.kind == EventKind::TimerAnchor {
                ensure!(
                    source.dependency_sequence == 0,
                    "Source control event owns a dependency"
                );
                prepared.push(PreparedEvent {
                    source,
                    receipt_cursor: prepared.len(),
                    receipt_start: None,
                });
                continue;
            }
            ensure!(
                source.dependency_sequence != 0,
                "Source dependency sequence is zero"
            );
            let mut receipt_start = None;
            if source.kind.is_admission() {
                let slot = slots.len();
                ensure!(
                    slots.insert(source.dependency_sequence, slot).is_none(),
                    "Source dependency has duplicate request events"
                );
                complete.push(false);
                open.push(VecDeque::new());
            } else {
                let slot = *slots
                    .get(&source.dependency_sequence)
                    .ok_or_else(|| anyhow::anyhow!("Source response has no preceding request"))?;
                ensure!(
                    !complete[slot],
                    "Source dependency has an event after its terminal event"
                );
                if source.kind.is_started() {
                    open[slot].push_back(prepared.len());
                } else if let Some(start) = open[slot].pop_front() {
                    ensure!(
                        prepared[start].source.kind.delivered() == source.kind,
                        "Source output receipt differs from its start"
                    );
                    prepared[start].receipt_cursor = prepared.len();
                    receipt_start = Some(prepared[start].source.sequence);
                }
                complete[slot] = source.kind.is_terminal();
            }
            prepared.push(PreparedEvent {
                source,
                receipt_cursor: prepared.len(),
                receipt_start,
            });
        }
        ensure!(
            complete.iter().all(|terminal| *terminal),
            "Source dependency has no terminal event"
        );
        ensure!(
            open.iter().all(VecDeque::is_empty),
            "Source output has no delivery receipt"
        );
        Ok(Arc::new(Self {
            events: prepared.into_boxed_slice(),
            slots,
        }))
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    pub fn events(&self) -> impl Iterator<Item = SourceEvent> + '_ {
        self.events.iter().map(|event| event.source)
    }

    pub fn dependency_count(&self) -> usize {
        self.slots.len()
    }

    pub fn contains(&self, dependency: u64) -> bool {
        self.slots.contains_key(&dependency)
    }

    pub fn is_request_sequence(&self, sequence: u64) -> bool {
        self.event(sequence)
            .is_some_and(|event| event.kind == EventKind::Request)
    }

    pub fn event(&self, sequence: u64) -> Option<SourceEvent> {
        self.events
            .binary_search_by_key(&sequence, |event| event.source.sequence)
            .ok()
            .map(|index| self.events[index].source)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotState {
    Available,
    Admitted,
    Delivering,
    Consumed,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Accepted,
    Waiting(SourceEvent),
}

/// A receipt is bound to an ordered output start and delivery generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryTicket {
    id: u64,
    receipt: SourceEvent,
    generation: u64,
}

#[derive(Debug)]
pub struct SequenceScheduler {
    plan: Arc<SequencePlan>,
    stream: Option<StreamWindow>,
    cursor: usize,
    slots: Vec<SlotState>,
    generation: u64,
    pending_delivery: HashMap<u64, (DeliveryTicket, bool)>,
    early_replies: HashMap<u64, early_reply::EarlyDelivery>,
    flushed_framing_ends: HashSet<u64>,
    event_gates: std::collections::BTreeSet<u64>,
    recorded_timer_gates: std::collections::BTreeMap<u64, RecordedTimerGate>,
    source_timers: runtime::SourceTimers,
    diagnosis: Option<(usize, u64)>,
    failed: bool,
}

impl SequenceScheduler {
    fn consecutive_parts(&self, dependency: u64, limit: usize) -> usize {
        let mut count = 0;
        let mut cursor = self.cursor;
        while count < limit {
            let Some(event) = self.event_at(cursor) else {
                break;
            };
            if event.source.dependency_sequence != dependency {
                break;
            }
            match event.source.kind {
                EventKind::ResponsePart => {
                    count += 1;
                    cursor += 1;
                }
                EventKind::ResponsePartStarted
                    if count > 0
                        && self.event_at(cursor + 1).is_some_and(|next| {
                            next.receipt_start == Some(event.source.sequence)
                        }) =>
                {
                    cursor += 1
                }
                _ => break,
            }
        }
        count
    }
    pub fn new(plan: Arc<SequencePlan>) -> Self {
        let count = plan.dependency_count();
        Self {
            slots: vec![SlotState::Available; count],
            plan,
            stream: None,
            cursor: 0,
            generation: 0,
            pending_delivery: HashMap::new(),
            early_replies: HashMap::new(),
            flushed_framing_ends: HashSet::new(),
            event_gates: Default::default(),
            recorded_timer_gates: Default::default(),
            source_timers: Default::default(),
            diagnosis: None,
            failed: false,
        }
    }

    pub fn expected(&self) -> Option<SourceEvent> {
        self.event_at(self.cursor).map(|event| event.source)
    }

    fn commit_driver(
        &mut self,
        sequence: u64,
        before_advance: impl FnOnce(SourceEvent) -> Result<()>,
    ) -> Result<()> {
        ensure!(!self.failed, "Replay sequence has failed");
        let Some(event) = self
            .expected()
            .filter(|event| event.sequence == sequence && event.kind.is_session_driver_event())
        else {
            bail!("driver event {sequence} is not the current Replay event");
        };
        ensure!(
            !self.event_is_gated(event),
            "driver event {sequence} is waiting for a Replay prerequisite"
        );
        before_advance(event)?;
        self.advance();
        self.drain_receipts();
        Ok(())
    }

    fn event_is_gated(&self, event: SourceEvent) -> bool {
        self.event_gates.contains(&event.sequence)
            || self.recorded_timer_gates.contains_key(&event.sequence)
            || self.source_timers.gates(event)
    }

    fn previous(&self) -> Option<SourceEvent> {
        if let Some(stream) = &self.stream {
            return stream.previous();
        }
        self.cursor
            .checked_sub(1)
            .map(|index| self.plan.events[index].source)
    }

    /// Call after the current native request and shared value rules have matched.
    /// A later request stays outside the finite claim until its recorded turn.
    pub fn admit(&mut self, dependency_sequence: u64) -> Result<Admission> {
        ensure!(!self.failed, "Replay sequence has failed");
        let status = self.slot_status(dependency_sequence).ok_or_else(|| {
            anyhow::anyhow!("request has no dependency in the frozen Source scope")
        })?;
        ensure!(
            status == SlotState::Available,
            "dependency is already admitted"
        );
        let Some(next) = self.event_at(self.cursor) else {
            bail!("request arrived after the recorded event sequence completed");
        };
        if !next.source.kind.is_admission()
            || next.source.dependency_sequence != dependency_sequence
            || self.event_is_gated(next.source)
        {
            return Ok(Admission::Waiting(next.source));
        }
        self.set_slot(dependency_sequence, SlotState::Admitted);
        self.advance();
        self.drain_receipts();
        Ok(Admission::Accepted)
    }

    /// A native output start authorizes I/O and releases subsequent readers.
    /// Its separately ordered completion still requires the actual wire receipt.
    pub fn reserve_delivery(&mut self, dependency_sequence: u64) -> Result<Option<DeliveryTicket>> {
        ensure!(!self.failed, "Replay sequence has failed");
        let Some(next) = self.event_at(self.cursor) else {
            return Ok(None);
        };
        if !self.early_replies.is_empty()
            && let Some(early) = self.early_replies.get_mut(&dependency_sequence)
        {
            return Ok(early.reserve_next(next.source, &self.source_timers));
        }
        if next.source.kind.is_admission()
            || next.source.dependency_sequence != dependency_sequence
            || self.event_is_gated(next.source)
        {
            return Ok(None);
        }
        ensure!(
            !self.pending_delivery.contains_key(&next.delivery_id()),
            "sequence output is already reserved"
        );
        ensure!(
            matches!(
                self.slot_status(dependency_sequence),
                Some(SlotState::Admitted | SlotState::Delivering)
            ),
            "output has no admitted request"
        );
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("delivery generation exhausted"))?;
        let ticket = DeliveryTicket {
            id: next.delivery_id(),
            receipt: next.receipt.unwrap_or(SourceEvent {
                kind: next.source.kind.delivered(),
                ..next.source
            }),
            generation: self.generation,
        };
        self.pending_delivery.insert(ticket.id, (ticket, false));
        self.set_slot(dependency_sequence, SlotState::Delivering);
        if next.source.kind.is_started() {
            self.advance();
            self.drain_receipts();
        }
        Ok(Some(ticket))
    }

    pub fn finish_delivery(&mut self, ticket: DeliveryTicket, succeeded: bool) -> Result<()> {
        self.check_delivery_ticket(ticket)?;
        if !succeeded {
            self.set_slot(ticket.receipt.dependency_sequence, SlotState::Failed);
            self.failed = true;
            bail!("recorded event delivery failed");
        }
        self.pending_delivery.insert(ticket.id, (ticket, true));
        self.drain_receipts();
        Ok(())
    }

    fn cancel_response_part(&mut self, ticket: DeliveryTicket) -> Result<()> {
        self.check_delivery_ticket(ticket)?;
        ensure!(
            ticket.receipt.kind == EventKind::ResponsePart,
            "client close can only cancel a reserved response part"
        );
        self.pending_delivery.insert(ticket.id, (ticket, true));
        self.drain_receipts();
        Ok(())
    }

    fn check_delivery_ticket(&self, ticket: DeliveryTicket) -> Result<()> {
        ensure!(!self.failed, "Replay sequence has failed");
        ensure!(
            self.pending_delivery.get(&ticket.id).copied() == Some((ticket, false)),
            "delivery receipt is stale or already committed"
        );
        Ok(())
    }

    fn drain_receipts(&mut self) {
        if self.failed {
            return;
        }
        while let Some(next) = self.event_at(self.cursor) {
            if self.event_is_gated(next.source) {
                break;
            }
            if next.source.kind == EventKind::TimerAnchor {
                self.advance();
                continue;
            }
            let dependency = next.source.dependency_sequence;
            if !self.flushed_framing_ends.is_empty()
                && self.flushed_framing_ends.contains(&dependency)
            {
                match next.source.kind {
                    EventKind::ResponseEndStarted => {
                        self.advance();
                        continue;
                    }
                    EventKind::ResponseEnd => {
                        self.flushed_framing_ends.remove(&dependency);
                        self.set_slot(dependency, SlotState::Consumed);
                        self.advance();
                        continue;
                    }
                    // A previously flushed row or header may still be waiting for
                    // its recorded receipt on the far side of another request.
                    EventKind::ResponsePart | EventKind::ResponseHeaders
                        if self.pending_delivery.contains_key(&next.delivery_id()) => {}
                    _ => {
                        self.set_slot(dependency, SlotState::Failed);
                        self.failed = true;
                        break;
                    }
                }
            }
            if !self.early_replies.is_empty()
                && (next.source.kind == EventKind::Request || next.source.kind.is_started())
                && let Some(early) = self.early_replies.get(&dependency)
            {
                let start = if next.source.kind == EventKind::Request {
                    early.first_start
                } else {
                    next.source.sequence
                };
                if !matches!(self.pending_delivery.get(&start), Some((_, true))) {
                    break;
                }
                self.advance();
                continue;
            }
            let Some((ticket, true)) = self.pending_delivery.get(&next.delivery_id()).copied()
            else {
                break;
            };
            debug_assert_eq!(ticket.receipt.kind, next.source.kind);
            debug_assert_eq!(
                ticket.receipt.dependency_sequence,
                next.source.dependency_sequence
            );
            self.pending_delivery.remove(&ticket.id);
            if !self.early_replies.is_empty() && next.source.kind == EventKind::ResponseEnd {
                self.early_replies.remove(&next.source.dependency_sequence);
            }
            self.set_slot(
                next.source.dependency_sequence,
                if next.source.kind.is_terminal() {
                    SlotState::Consumed
                } else {
                    SlotState::Admitted
                },
            );
            self.advance();
        }
    }

    /// Deduplicate a bounded missing-request diagnosis under one ownership view.
    pub fn missing_request(&mut self, ownership_revision: u64) -> Option<SourceEvent> {
        let expected = self.expected()?;
        if expected.kind != EventKind::Request
            || self.diagnosis == Some((self.cursor, ownership_revision))
        {
            return None;
        }
        self.diagnosis = Some((self.cursor, ownership_revision));
        Some(expected)
    }

    pub fn consumed(&self, dependency_sequence: u64) -> bool {
        self.slot_status(dependency_sequence) == Some(SlotState::Consumed)
    }

    pub fn complete(&self) -> bool {
        !self.failed && self.total() == Some(self.cursor)
    }

    pub fn abort(&mut self) {
        self.failed = true;
    }
    pub fn failed(&self) -> bool {
        self.failed
    }
}

#[cfg(test)]
mod tests;

pub mod candidate_selection;
pub mod case;
pub mod command;
pub mod exchange;
pub mod input;
