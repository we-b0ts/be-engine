//! Native output reservations and publication after successful wire I/O.
use super::*;
use std::collections::VecDeque;

impl SequenceClaim {
    /// Reserve a finite end whose Source flush also acknowledged the headers.
    pub(crate) fn reserve_coflushed_end(&self) -> Result<Option<crate::DeliveryTicket>> {
        let delivery = self.0.delivery.lock().expect("sequence delivery poisoned");
        let mut state = self
            .0
            .runtime
            .state
            .lock()
            .expect("sequence runtime poisoned");
        let Delivery::Reserved { ticket, source, .. } = *delivery else {
            return Ok(None);
        };
        let scheduler = &mut state.scheduler;
        let (Some(end_start), Some(headers), Some(end)) = (
            scheduler.event_at(scheduler.cursor),
            scheduler.event_at(scheduler.cursor + 1),
            scheduler.event_at(scheduler.cursor + 2),
        ) else {
            return Ok(None);
        };
        let dependency = self.0.dependency;
        if source.kind != EventKind::ResponseHeaders
            || scheduler.early_replies.contains_key(&dependency)
            || end_start.source.kind != EventKind::ResponseEndStarted
            || headers.source.kind != EventKind::ResponseHeaders
            || end.source.kind != EventKind::ResponseEnd
            || end_start.source.dependency_sequence != dependency
            || headers.receipt_start != Some(ticket.id)
            || end.receipt_start != Some(end_start.source.sequence)
            || headers.source.offset_micros != end.source.offset_micros
            || [end_start, headers, end]
                .iter()
                .any(|event| scheduler.event_is_gated(event.source))
        {
            return Ok(None);
        }
        scheduler.reserve_delivery(dependency)
    }

    /// Commit headers after the shared write and flush, leaving End to the caller.
    pub(crate) fn publish_coflushed_headers(&self, end: crate::DeliveryTicket) -> Result<()> {
        self.publish_coflushed_prefix(EventKind::ResponseHeaders, |_| Ok((VecDeque::new(), end)))
    }

    /// All remaining rows share the flush with End. The caller still publishes
    /// End together with the semantic delivery under the admission lock.
    pub(crate) fn publish_coflushed_tail(&self, parts: usize) -> Result<()> {
        self.publish_coflushed_prefix(EventKind::ResponsePart, |scheduler| {
            scheduler
                .early_replies
                .get_mut(&self.0.dependency)
                .context("co-flushed response lost its tail reservation")?
                .take_coflushed_tail(parts)
        })
    }

    fn publish_coflushed_prefix(
        &self,
        kind: EventKind,
        tail: impl FnOnce(&mut SequenceScheduler) -> Result<(VecDeque<DeliveryTicket>, DeliveryTicket)>,
    ) -> Result<()> {
        let runtime = &self.0.runtime;
        let mut delivery = self.0.delivery.lock().expect("sequence delivery poisoned");
        let mut state = runtime.state.lock().expect("sequence runtime poisoned");
        let Delivery::Reserved {
            ticket,
            source,
            after_target_exit,
            ..
        } = *delivery
        else {
            anyhow::bail!("co-flushed response lost its first output reservation");
        };
        ensure!(
            source.kind == kind,
            "co-flushed response has incompatible output"
        );
        let (remaining, end) = tail(&mut state.scheduler)?;
        ensure!(
            end.receipt.kind == EventKind::ResponseEnd
                && end.receipt.dependency_sequence == self.0.dependency,
            "co-flushed response has incompatible boundaries"
        );
        let previous = state.scheduler.previous();
        for ticket in std::iter::once(ticket).chain(remaining) {
            state.scheduler.finish_delivery(ticket, true)?;
        }
        *delivery = Delivery::Reserved {
            ticket: end,
            source: end.receipt,
            after_target_exit,
            not_before: None,
        };
        let progressed = state.scheduler.previous() != previous;
        if progressed && runtime.tracks_progress() {
            state.record_progress();
        }
        let notifications = state.notifications(progressed);
        drop(state);
        drop(delivery);
        runtime.notify(notifications);
        Ok(())
    }

    /// Fast Session Replay may flush a protocol's framing end with its last
    /// part. The scheduler will retire its actual receipt at the Source end.
    pub(crate) fn reserve_framing_end(&self) -> Result<bool> {
        let runtime = &self.0.runtime;
        if !runtime.is_session_trace() || runtime.fast_gap_cap.is_none() {
            return Ok(false);
        }
        let mut delivery = self.0.delivery.lock().expect("sequence delivery poisoned");
        let state = runtime.state.lock().expect("sequence runtime poisoned");
        ensure!(
            !state.scheduler.failed() && matches!(*delivery, Delivery::Waiting),
            "framing end has no live output claim"
        );
        if state.target_exited
            || state
                .scheduler
                .early_replies
                .contains_key(&self.0.dependency)
            || state
                .scheduler
                .expected()
                .is_some_and(|event| event.dependency_sequence == self.0.dependency)
        {
            return Ok(false);
        }
        *delivery = Delivery::FramingEnd;
        Ok(true)
    }

    /// Publish only after successful native write/flush or observed termination.
    /// A completed operation can await its recorded commit position while the
    /// framework continues accepting causally subsequent requests.
    pub fn publish(&self) -> Result<()> {
        self.publish_parts(1)
    }
    pub fn consecutive_parts(&self, limit: usize) -> usize {
        {
            let delivery = self.0.delivery.lock().expect("sequence delivery poisoned");
            if limit == 0
                || !matches!(
                    *delivery,
                    Delivery::Reserved {
                        source: SourceEvent {
                            kind: EventKind::ResponsePart,
                            ..
                        },
                        ..
                    }
                )
            {
                return 0;
            }
            if self.0.runtime.session_timing
                || self
                    .0
                    .runtime
                    .fast_gap_cap
                    .is_some_and(|cap| !cap.is_zero())
            {
                return 1;
            }
            self.0
                .runtime
                .state
                .lock()
                .expect("sequence runtime poisoned")
                .scheduler
                .consecutive_parts(self.0.dependency, limit)
                .max(1)
        }
    }
    pub fn publish_parts(&self, count: usize) -> Result<()> {
        self.finish_parts(count, |scheduler, ticket| {
            scheduler.finish_delivery(ticket, true)
        })
    }

    pub(crate) fn retire_client_closed_parts(&self, count: usize) -> Result<()> {
        ensure!(
            self.reserved_kind() == Some(EventKind::ResponsePart),
            "client close has no reserved response part"
        );
        self.finish_parts(count, SequenceScheduler::cancel_response_part)
    }

    fn finish_parts(
        &self,
        count: usize,
        finish: impl Fn(&mut SequenceScheduler, crate::DeliveryTicket) -> Result<()>,
    ) -> Result<()> {
        let mut delivery = self.0.delivery.lock().expect("sequence delivery poisoned");
        let mut state = self
            .0
            .runtime
            .state
            .lock()
            .expect("sequence runtime poisoned");
        let previous = state.scheduler.previous();
        let terminal = match *delivery {
            Delivery::FramingEnd if count == 1 => {
                ensure!(
                    !state.scheduler.failed()
                        && state
                            .scheduler
                            .flushed_framing_ends
                            .insert(self.0.dependency),
                    "framing end was cancelled or already published"
                );
                state.scheduler.drain_receipts();
                true
            }
            Delivery::Reserved {
                mut ticket, source, ..
            } => {
                ensure!(
                    count > 0
                        && (count == 1
                            || !state
                                .scheduler
                                .early_replies
                                .contains_key(&self.0.dependency)
                                && state.scheduler.consecutive_parts(self.0.dependency, count)
                                    == count),
                    "wire receipt crosses a recorded output barrier"
                );
                finish(&mut state.scheduler, ticket)?;
                for _ in 1..count {
                    ticket = state
                        .scheduler
                        .reserve_delivery(self.0.dependency)?
                        .context("contiguous output reservation is unavailable")?;
                    finish(&mut state.scheduler, ticket)?;
                }
                source.kind.is_terminal()
            }
            _ => anyhow::bail!("sequence output has no reserved wire delivery"),
        };
        let progressed = state.scheduler.previous() != previous;
        if progressed && self.0.runtime.tracks_progress() {
            state.record_progress();
        }
        let finished_stalled_reply =
            terminal && state.stalled_read_in_flight == Some(self.0.dependency);
        if finished_stalled_reply {
            state.stalled_read_in_flight = None;
        }
        *delivery = if terminal {
            Delivery::TerminalPublished(self.0.dependency)
        } else {
            Delivery::Waiting
        };
        delivery.refresh(&state.scheduler);
        let failed = state.scheduler.failed();
        let mut notifications = state.notifications(progressed);
        // Another read may now reply while the same primary output is pending.
        notifications.requests |= finished_stalled_reply && state.pending > 0;
        drop(state);
        drop(delivery);
        self.0.runtime.notify(notifications);
        ensure!(!failed, "wire receipt differs from the recorded output");
        Ok(())
    }
}
