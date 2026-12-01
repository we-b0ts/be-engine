//! Keep early replies in the normal delivery and cancellation lifecycle.
use super::*;
use crate::early_reply::{EarlyReply, MAX_EVENTS, MAX_SOURCE_GAP_MICROS, ReplyOrder};

impl SequenceRuntime {
    pub fn needs_stream_refill(&self, low_water: usize) -> bool {
        let state = self.state.lock().expect("sequence runtime poisoned");
        let scheduler = &state.scheduler;
        let buffered = scheduler.buffered();
        buffered <= low_water
            || state.early_reply_buffer_until.is_some_and(|(limit, time)| {
                let end = scheduler.cursor + buffered;
                end < limit
                    && scheduler.total().is_none()
                    && scheduler
                        .event_at(end - 1)
                        .is_some_and(|entry| entry.source.offset_micros < time)
            })
    }

    pub(crate) fn request_early_read_window(&self, head: SourceEvent) {
        if !self.streaming || self.fast_gap_cap.is_none() {
            return;
        }
        let mut state = self.state.lock().expect("sequence runtime poisoned");
        let scheduler = &state.scheduler;
        let end = scheduler.cursor + scheduler.buffered();
        let requested = scheduler.cursor + MAX_EVENTS;
        let time = head.offset_micros.saturating_add(MAX_SOURCE_GAP_MICROS);
        if scheduler.expected() != Some(head)
            || scheduler.failed()
            || scheduler.event_is_gated(head.sequence)
            || scheduler.total().is_some()
            || requested <= end
            || state
                .early_reply_buffer_until
                .is_some_and(|(limit, _)| requested <= limit)
            || scheduler
                .event_at(end - 1)
                .is_some_and(|entry| entry.source.offset_micros >= time)
        {
            return;
        }
        tracing::trace!(
            head = head.sequence,
            requested,
            buffered = scheduler.buffered(),
            "extend early reply Source window"
        );
        state.early_reply_buffer_until = Some((requested, time));
        drop(state);
        self.changed
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub(crate) fn plan_early_reply(
        &self,
        dependency: u64,
        order: ReplyOrder,
    ) -> Option<EarlyReply> {
        if !self.streaming || self.fast_gap_cap.is_none() {
            return None;
        }
        let state = self.state.lock().expect("sequence runtime poisoned");
        if state.message_batch_reserved {
            return None;
        }
        state.scheduler.plan_early_reply(dependency, order)
    }

    pub(crate) fn claim_early_reply(self: &Arc<Self>, plan: EarlyReply) -> Result<SequenceClaim> {
        let mut state = self.state.lock().expect("sequence runtime poisoned");
        let dependency = plan.receipt.dependency_sequence;
        let delivery = state.reserve_early_reply(plan, self.fast_gap_cap)?;
        Ok(SequenceClaim(Arc::new(Claim {
            runtime: self.clone(),
            dependency,
            early_reply_possible: false,
            delivery: Mutex::new(delivery),
        })))
    }
}

impl State {
    fn reserve_early_reply(&mut self, plan: EarlyReply, cap: Option<Duration>) -> Result<Delivery> {
        ensure!(
            !self.message_batch_reserved && !self.target_exited,
            "Source frontier cannot accept an early reply"
        );
        let not_before = self.event_due(
            plan.start,
            Some(cap.context("early replies require fast Replay")?),
        );
        let source = plan.receipt;
        let ticket = self.scheduler.reserve_early_reply(plan)?;
        Ok(Delivery::Reserved {
            ticket,
            source,
            after_target_exit: false,
            not_before,
        })
    }
}

impl SequenceClaim {
    pub fn early_reply_possible(&self) -> bool {
        self.0.early_reply_possible
    }

    pub fn early_reply_updates(&self) -> watch::Receiver<u64> {
        self.0.runtime.subscribe()
    }

    pub fn reserve_fifo_reply(&self) -> Result<bool> {
        match self.plan_admitted_early_reply(ReplyOrder::Fifo) {
            Some(plan) => self.reserve_admitted_early_reply(plan),
            None => {
                if let Some(head) = self.0.runtime.expected() {
                    self.0.runtime.request_early_read_window(head);
                }
                Ok(false)
            }
        }
    }

    pub(crate) fn plan_admitted_early_reply(&self, order: ReplyOrder) -> Option<EarlyReply> {
        self.0
            .early_reply_possible
            .then(|| self.0.runtime.plan_early_reply(self.0.dependency, order))
            .flatten()
    }

    pub(crate) fn reserve_admitted_early_reply(&self, plan: EarlyReply) -> Result<bool> {
        let mut delivery = self.0.delivery.lock().expect("sequence delivery poisoned");
        let runtime = &self.0.runtime;
        let mut state = runtime.state.lock().expect("sequence runtime poisoned");
        // An ordered output may have become available while checking the
        // protocol facts. In that case the usual writer still owns it.
        if matches!(*delivery, Delivery::Waiting)
            && state
                .scheduler
                .expected()
                .is_some_and(|event| event.sequence == plan.head)
            && !state.message_batch_reserved
            && !state.target_exited
        {
            *delivery = state.reserve_early_reply(plan, runtime.fast_gap_cap)?;
            return Ok(true);
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(sequence: u64, dependency: u64, kind: EventKind, start: Option<u64>) -> StreamEvent {
        StreamEvent {
            source: SourceEvent {
                sequence,
                dependency_sequence: dependency,
                offset_micros: sequence,
                kind,
            },
            receipt_start: start,
        }
    }

    fn schedule() -> Vec<StreamEvent> {
        use EventKind::*;
        vec![
            event(1, 1, Request, None),
            event(2, 1, ResponseEndStarted, None),
            event(3, 1, ResponseEnd, Some(2)),
            event(4, 4, Request, None),
            event(5, 4, ResponseEndStarted, None),
            event(6, 4, ResponseEnd, Some(5)),
        ]
    }

    #[tokio::test]
    async fn settles_a_flushed_reply_only_at_its_source_position() -> Result<()> {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        runtime.push_stream(schedule(), true)?;
        let plan = runtime
            .plan_early_reply(4, ReplyOrder::IndependentRead)
            .unwrap();
        let early = runtime.claim_early_reply(plan)?;
        let deadline = Instant::now() + Duration::from_secs(1);
        early.wait_delivery(deadline).await?;
        early.publish()?;
        assert_eq!(runtime.progress().matched, 0);
        assert!(!early.complete());

        let first = runtime.admit(1)?;
        first.wait_delivery(deadline).await?;
        first.publish()?;
        assert!(early.complete());
        assert_eq!(runtime.progress().last_sequence, Some(6));
        assert!(runtime.complete());
        Ok(())
    }

    #[tokio::test]
    async fn dropped_early_claim_does_not_advance_past_an_unwritten_request() -> Result<()> {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        runtime.push_stream(schedule(), true)?;
        let early = runtime.claim_early_reply(
            runtime
                .plan_early_reply(4, ReplyOrder::IndependentRead)
                .unwrap(),
        )?;
        let first = runtime.admit(1)?;
        first
            .wait_delivery(Instant::now() + Duration::from_secs(1))
            .await?;
        first.publish()?;
        assert_eq!(runtime.progress().last_sequence, Some(3));
        drop(early);
        assert!(runtime.failed());
        assert_eq!(runtime.expected().unwrap().sequence, 4);
        Ok(())
    }

    #[test]
    fn requires_complete_output_and_respects_driver_and_timer_barriers() -> Result<()> {
        let fast = Some(Duration::ZERO);
        let gated = SequenceRuntime::streaming_session(fast, [5]);
        gated.push_stream(schedule(), true)?;
        assert!(
            gated
                .plan_early_reply(4, ReplyOrder::IndependentRead)
                .is_none()
        );

        let timed = SequenceRuntime::streaming_session(None, []);
        timed.push_stream(schedule(), true)?;
        assert!(
            timed
                .plan_early_reply(4, ReplyOrder::IndependentRead)
                .is_none()
        );

        let driver = SequenceRuntime::streaming_session(fast, []);
        let mut events = schedule();
        events[4] = event(5, 0, EventKind::SessionReady, None);
        events[5] = event(6, 4, EventKind::ResponseEndStarted, None);
        events.push(event(7, 4, EventKind::ResponseEnd, Some(6)));
        driver.push_stream(events, true)?;
        assert!(
            driver
                .plan_early_reply(4, ReplyOrder::IndependentRead)
                .is_none()
        );

        let incomplete = SequenceRuntime::streaming_session(fast, []);
        let mut events = schedule();
        let receipt = events.pop().unwrap();
        incomplete.push_stream(events, false)?;
        assert!(
            incomplete
                .plan_early_reply(4, ReplyOrder::IndependentRead)
                .is_none()
        );
        incomplete.push_stream(vec![receipt], true)?;
        assert!(
            incomplete
                .plan_early_reply(4, ReplyOrder::IndependentRead)
                .is_some()
        );
        Ok(())
    }

    #[test]
    fn requests_a_bounded_window_without_advancing_primary_events() -> Result<()> {
        use EventKind::*;
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        let initial = vec![
            event(1, 1, Request, None),
            event(2, 1, ResponseEndStarted, None),
            event(3, 1, ResponseEnd, Some(2)),
            event(4, 0, PrimaryResponseEnd, None),
        ];
        runtime.push_stream(initial, false)?;
        assert!(!runtime.needs_stream_refill(3));
        runtime.request_early_read_window(runtime.expected().unwrap());
        assert!(runtime.needs_stream_refill(3));

        let mut tail = (5..80)
            .map(|sequence| event(sequence, 0, PrimaryResponsePart, None))
            .collect::<Vec<_>>();
        let mut request = event(80, 80, Request, None);
        request.source.offset_micros = 125_000;
        let mut start = event(81, 80, ResponseEndStarted, None);
        start.source.offset_micros = 126_000;
        let mut receipt = event(82, 80, ResponseEnd, Some(81));
        receipt.source.offset_micros = 127_000;
        tail.extend([request, start, receipt]);
        runtime.push_stream(tail, true)?;
        assert!(!runtime.needs_stream_refill(3));
        assert!(
            runtime
                .plan_early_reply(80, ReplyOrder::IndependentRead)
                .is_some()
        );
        assert_eq!(runtime.progress().matched, 0);
        Ok(())
    }
}
