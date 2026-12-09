//! Keep early replies in the normal delivery and cancellation lifecycle.
use super::*;
use crate::early_reply::{EarlyReply, MAX_SOURCE_GAP_MICROS, ReplyOrder};

const STALLED_READ_DELAY: Duration = Duration::from_millis(3);

pub(crate) struct StalledReadWindow {
    pub(crate) requests: crate::stream::RequestWindow,
    timer_release_revision: u64,
}

impl SequenceRuntime {
    pub(crate) fn allows_stalled_replies(&self) -> bool {
        self.streaming && self.fast_gap_cap.is_some()
    }

    pub fn stalled_read_retry_at(&self) -> Option<Instant> {
        self.fast_gap_cap.filter(|_| self.streaming)?;
        let state = self.state.lock().expect("sequence runtime poisoned");
        state.stalled_read_retry_at()
    }

    pub(crate) fn stalled_read_window(&self, head: SourceEvent) -> Option<StalledReadWindow> {
        self.fast_gap_cap.filter(|_| self.streaming)?;
        let mut state = self.state.lock().expect("sequence runtime poisoned");
        if state.scheduler.expected() != Some(head)
            || state.stalled_read_retry_at()? > Instant::now()
        {
            return None;
        }
        let window = state.scheduler.early_read_window(head)?;
        if window.refilling {
            self.extend_buffer(
                &mut state,
                head.offset_micros
                    .saturating_add(MAX_SOURCE_GAP_MICROS)
                    .saturating_add(1),
            );
        }
        Some(StalledReadWindow {
            requests: window,
            timer_release_revision: state.timer_release_revision,
        })
    }

    pub(crate) fn plan_stalled_read_reply(
        &self,
        dependency: u64,
        window: &StalledReadWindow,
    ) -> Option<EarlyReply> {
        let state = self.state.lock().expect("sequence runtime poisoned");
        // A released timer may have made an earlier exact match eligible
        // since the caller tried it. Retry the ordered scan with fresh gates.
        if state.timer_release_revision != window.timer_release_revision
            || state.message_batch_reserved
        {
            return None;
        }
        let mut plan = state
            .scheduler
            .plan_early_reply(dependency, ReplyOrder::StalledRead)?;
        plan.timer_release_revision = Some(window.timer_release_revision);
        Some(plan)
    }

    pub(crate) fn request_early_read_window(&self, head: SourceEvent) {
        if !self.streaming || self.fast_gap_cap.is_none() {
            return;
        }
        let mut state = self.state.lock().expect("sequence runtime poisoned");
        if state.scheduler.expected() != Some(head) || state.scheduler.event_is_gated(head) {
            return;
        }
        let until = head.offset_micros.saturating_add(MAX_SOURCE_GAP_MICROS);
        self.extend_buffer(&mut state, until);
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

    pub(crate) fn claim_early_reply(
        self: &Arc<Self>,
        plan: EarlyReply,
    ) -> Result<Option<SequenceClaim>> {
        let mut state = self.state.lock().expect("sequence runtime poisoned");
        let dependency = plan.receipt.dependency_sequence;
        let Some(delivery) = state.reserve_early_reply(plan, self.fast_gap_cap)? else {
            return Ok(None);
        };
        Ok(Some(SequenceClaim(Arc::new(Claim {
            runtime: self.clone(),
            dependency,
            early_reply_possible: false,
            delivery: Mutex::new(delivery),
        }))))
    }
}

impl State {
    fn stalled_read_retry_at(&self) -> Option<Instant> {
        let head = self.scheduler.expected()?;
        // A dependency request or primary response can wait for an earlier reply.
        if !(head.kind == EventKind::Request || head.kind.is_primary_response())
            || self.stalled_read_in_flight.is_some()
            || self.scheduler.source_timers.gates(head)
            || self.scheduler.failed()
            || self.session_stopped
            || self.target_exited
        {
            return None;
        }
        self.progressed_at?.checked_add(STALLED_READ_DELAY)
    }

    fn reserve_early_reply(
        &mut self,
        plan: EarlyReply,
        cap: Option<Duration>,
    ) -> Result<Option<Delivery>> {
        if self.message_batch_reserved
            || self.target_exited
            || plan
                .timer_release_revision
                .is_some_and(|revision| revision != self.timer_release_revision)
        {
            return Ok(None);
        }
        let stalled = plan.is_stalled_read();
        if stalled
            && self
                .stalled_read_retry_at()
                .is_none_or(|retry_at| Instant::now() < retry_at)
        {
            return Ok(None);
        }
        let not_before = self.event_due(
            plan.first_start(),
            Some(cap.context("early replies require fast Replay")?),
        );
        let Some(ticket) = self.scheduler.reserve_early_reply(plan)? else {
            return Ok(None);
        };
        if stalled {
            self.stalled_read_in_flight = Some(ticket.receipt.dependency_sequence);
        }
        Ok(Some(Delivery::Reserved {
            ticket,
            source: ticket.receipt,
            after_target_exit: false,
            not_before,
        }))
    }
}

impl SequenceClaim {
    pub(crate) fn uses_unpaced_session(&self) -> bool {
        let runtime = &self.0.runtime;
        runtime.streaming && runtime.fast_gap_cap == Some(Duration::ZERO)
    }

    pub(crate) fn reserve_contiguous_tail(&self, parts: usize) -> Result<bool> {
        if !self.uses_unpaced_session() {
            return Ok(false);
        }
        let runtime = &self.0.runtime;
        let mut delivery = self.0.delivery.lock().expect("sequence delivery poisoned");
        if !matches!(*delivery, Delivery::Waiting) {
            return Ok(false);
        }
        let mut state = runtime.state.lock().expect("sequence runtime poisoned");
        let Some(plan) = state
            .scheduler
            .plan_contiguous_tail(self.0.dependency, parts)
        else {
            return Ok(false);
        };
        let Some(reserved) = state.reserve_early_reply(plan, runtime.fast_gap_cap)? else {
            return Ok(false);
        };
        *delivery = reserved;
        Ok(true)
    }

    pub fn early_reply_possible(&self) -> bool {
        self.0.early_reply_possible
    }

    pub fn can_resume_stalled_reply(&self) -> bool {
        self.0.runtime.allows_stalled_replies()
    }

    pub fn early_reply_updates(&self) -> watch::Receiver<u64> {
        self.0.runtime.subscribe()
    }

    pub fn stalled_read_retry_at(&self) -> Option<Instant> {
        let runtime = &self.0.runtime;
        if !self.can_resume_stalled_reply() {
            return None;
        }
        let state = runtime.state.lock().expect("sequence runtime poisoned");
        if state.scheduler.expected()?.sequence <= self.0.dependency
            || state
                .scheduler
                .early_replies
                .contains_key(&self.0.dependency)
            || !matches!(
                state.scheduler.slot_status(self.0.dependency),
                Some(crate::SlotState::Admitted | crate::SlotState::Delivering)
            )
        {
            return None;
        }
        state.stalled_read_retry_at()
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
        if !self.0.early_reply_possible && !matches!(order, ReplyOrder::StalledReadTail { .. }) {
            return None;
        }
        let runtime = &self.0.runtime;
        let plan = runtime.plan_early_reply(self.0.dependency, order);
        if plan.is_none()
            && (order == ReplyOrder::ConcurrentRead || order.is_stalled_read())
            && let Some(head) = runtime.expected()
            && (head.kind == EventKind::Request
                || (order.is_stalled_read() && head.kind.is_primary_response()))
            && head.sequence > self.0.dependency
        {
            if order.is_stalled_read() {
                let _ = runtime.stalled_read_window(head);
            } else {
                runtime.request_early_read_window(head);
            }
        }
        plan
    }

    pub(crate) fn reserve_admitted_early_reply(&self, plan: EarlyReply) -> Result<bool> {
        let mut delivery = self.0.delivery.lock().expect("sequence delivery poisoned");
        let runtime = &self.0.runtime;
        let mut state = runtime.state.lock().expect("sequence runtime poisoned");
        // An ordered output may have become available while checking the
        // protocol facts. In that case the usual writer still owns it.
        if matches!(*delivery, Delivery::Waiting)
            && let Some(reserved) = state.reserve_early_reply(plan, runtime.fast_gap_cap)?
        {
            *delivery = reserved;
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

    #[tokio::test(start_paused = true)]
    async fn a_timer_release_restarts_stalled_matching_from_the_first_candidate() -> Result<()> {
        use EventKind::*;
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        let mut events = schedule();
        events.extend([
            event(7, 7, Request, None),
            event(8, 7, ResponseEndStarted, None),
            event(9, 7, ResponseEnd, Some(8)),
        ]);
        runtime.push_stream(events, true)?;
        let gate = runtime.hold_learned_timer(4).unwrap();
        tokio::time::advance(STALLED_READ_DELAY).await;
        let head = runtime.expected().unwrap();
        let window = runtime.stalled_read_window(head).unwrap();
        assert!(runtime.plan_stalled_read_reply(4, &window).is_none());

        drop(gate);
        assert_eq!(runtime.expected(), Some(head));
        assert!(runtime.plan_stalled_read_reply(7, &window).is_none());

        let window = runtime.stalled_read_window(head).unwrap();
        let later = runtime.plan_stalled_read_reply(7, &window).unwrap();
        drop(runtime.hold_learned_timer(4).unwrap());
        assert!(runtime.claim_early_reply(later)?.is_none());

        let window = runtime.stalled_read_window(head).unwrap();
        let first = runtime.plan_stalled_read_reply(4, &window).unwrap();
        assert!(runtime.claim_early_reply(first)?.is_some());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_request_serializes_read_replies_after_the_delay() -> Result<()> {
        use EventKind::*;
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        runtime.push_stream(
            vec![
                event(1, 1, Request, None),
                event(2, 2, Request, None),
                event(3, 3, Request, None),
                event(4, 1, ResponseEndStarted, None),
                event(5, 1, ResponseEnd, Some(4)),
                event(6, 2, ResponseEndStarted, None),
                event(7, 2, ResponseEnd, Some(6)),
                event(8, 3, ResponseEndStarted, None),
                event(9, 3, ResponseEnd, Some(8)),
            ],
            true,
        )?;
        let first = runtime.admit(1)?;
        let second = runtime.admit(2)?;
        let wait = STALLED_READ_DELAY - Duration::from_millis(1);
        tokio::time::advance(wait).await;
        let plan = first
            .plan_admitted_early_reply(ReplyOrder::StalledRead)
            .unwrap();
        assert!(!first.reserve_admitted_early_reply(plan)?);

        tokio::time::advance(Duration::from_millis(1)).await;
        let plan = first
            .plan_admitted_early_reply(ReplyOrder::StalledRead)
            .unwrap();
        assert!(first.reserve_admitted_early_reply(plan)?);
        let plan = second
            .plan_admitted_early_reply(ReplyOrder::StalledRead)
            .unwrap();
        assert!(!second.reserve_admitted_early_reply(plan)?);
        assert_eq!(runtime.expected().unwrap().sequence, 3);
        assert!(second.stalled_read_retry_at().is_none());

        first
            .wait_delivery(Instant::now() + Duration::from_secs(1))
            .await?;
        first.publish()?;
        assert_eq!(runtime.expected().unwrap().sequence, 3);
        let plan = second
            .plan_admitted_early_reply(ReplyOrder::StalledRead)
            .unwrap();
        assert!(second.reserve_admitted_early_reply(plan)?);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_reply_completion_wakes_pending_reads_during_primary_output() -> Result<()> {
        use EventKind::*;
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        runtime.push_stream(
            vec![
                event(1, 1, Request, None),
                event(2, 1, ResponseEndStarted, None),
                event(3, 1, ResponseEnd, Some(2)),
                event(4, 0, PrimaryResponseHeaders, None),
                event(5, 5, Request, None),
                event(6, 5, ResponseEndStarted, None),
                event(7, 5, ResponseEnd, Some(6)),
                event(8, 8, Request, None),
                event(9, 8, ResponseEndStarted, None),
                event(10, 8, ResponseEnd, Some(9)),
            ],
            true,
        )?;
        let deadline = Instant::now() + Duration::from_secs(1);
        let normal = runtime.admit(1)?;
        normal.wait_delivery(deadline).await?;
        normal.publish()?;
        let head = runtime.expected().unwrap();
        assert_eq!(head.kind, PrimaryResponseHeaders);
        let _pending = runtime.pending(128)?;
        let mut requests = runtime.subscribe_requests();
        tokio::time::advance(STALLED_READ_DELAY).await;
        let window = runtime.stalled_read_window(head).unwrap();
        let first = runtime.plan_stalled_read_reply(5, &window).unwrap();
        let first = runtime.claim_early_reply(first)?.unwrap();
        assert!(runtime.stalled_read_window(head).is_none());
        requests.borrow_and_update();

        first.wait_delivery(deadline).await?;
        first.publish()?;

        assert_eq!(runtime.expected(), Some(head));
        assert!(requests.has_changed()?);
        let window = runtime.stalled_read_window(head).unwrap();
        let second = runtime.plan_stalled_read_reply(8, &window).unwrap();
        let second = runtime.claim_early_reply(second)?.unwrap();
        second.wait_delivery(deadline).await?;
        second.publish()?;
        runtime.commit_driver(head.sequence)?;
        assert!(runtime.complete());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_admitted_reply_refills_past_a_request_checkpoint() -> Result<()> {
        use EventKind::*;
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), [2]);
        runtime.push_stream(
            vec![event(1, 1, Request, None), event(2, 2, Request, None)],
            false,
        )?;
        let read = runtime.admit(1)?;
        tokio::time::advance(STALLED_READ_DELAY).await;
        assert!(read.stalled_read_retry_at().is_some());
        assert!(!runtime.needs_stream_refill(0));
        assert!(
            read.plan_admitted_early_reply(ReplyOrder::StalledRead)
                .is_none()
        );
        assert!(runtime.needs_stream_refill(0));

        runtime.push_stream(
            vec![
                event(3, 1, ResponseEndStarted, None),
                event(4, 1, ResponseEnd, Some(3)),
                event(5, 2, ResponseEndStarted, None),
                event(6, 2, ResponseEnd, Some(5)),
            ],
            true,
        )?;
        let timer = runtime.hold_learned_timer(3).unwrap();
        assert!(
            read.plan_admitted_early_reply(ReplyOrder::StalledRead)
                .is_none()
        );
        drop(timer);

        let plan = read
            .plan_admitted_early_reply(ReplyOrder::StalledRead)
            .unwrap();
        assert!(read.reserve_admitted_early_reply(plan)?);
        read.wait_delivery(Instant::now() + Duration::from_secs(1))
            .await?;
        read.publish()?;
        assert_eq!(runtime.expected().unwrap().sequence, 2);
        assert!(runtime.event_is_gated(2));
        Ok(())
    }

    #[tokio::test]
    async fn independent_read_retains_order_across_timer_registration_and_process_wake()
    -> Result<()> {
        use crate::RecordedTimerGate;
        use EventKind::*;
        for gate in [
            RecordedTimerGate::Registration,
            RecordedTimerGate::ProcessWake,
            RecordedTimerGate::Terminal,
        ] {
            let runtime = SequenceRuntime::streaming_session_with_timers(
                Some(Duration::ZERO),
                [],
                [(2, gate)],
            );
            runtime.push_stream(
                vec![
                    event(1, 1, Request, None),
                    event(2, 0, TimerAnchor, None),
                    event(3, 3, Request, None),
                    event(4, 3, ResponseEndStarted, None),
                    event(5, 3, ResponseEnd, Some(4)),
                    event(6, 1, ResponseEndStarted, None),
                    event(7, 1, ResponseEnd, Some(6)),
                ],
                true,
            )?;
            let plan = runtime.plan_early_reply(3, ReplyOrder::IndependentRead);
            if gate == RecordedTimerGate::Terminal {
                assert!(plan.is_none());
                continue;
            }
            let read = runtime.claim_early_reply(plan.unwrap())?.unwrap();
            read.wait_delivery(Instant::now() + Duration::from_secs(1))
                .await?;
            read.publish()?;
            assert_eq!(runtime.expected().unwrap().sequence, 1);
            assert!(runtime.event_is_gated(2));
            assert_eq!(runtime.progress().matched, 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn settles_a_flushed_reply_only_at_its_source_position() -> Result<()> {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        runtime.push_stream(schedule(), true)?;
        let plan = runtime
            .plan_early_reply(4, ReplyOrder::IndependentRead)
            .unwrap();
        let early = runtime.claim_early_reply(plan)?.unwrap();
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
    async fn fifo_predecessor_can_flush_after_another_wire_advances_the_frontier() -> Result<()> {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        runtime.push_stream(schedule(), true)?;
        let plan = runtime.plan_early_reply(4, ReplyOrder::Fifo).unwrap();
        let duplicate = runtime.plan_early_reply(4, ReplyOrder::Fifo).unwrap();
        let first = runtime.admit(1)?;
        let early = runtime.claim_early_reply(plan)?.unwrap();
        assert!(runtime.claim_early_reply(duplicate)?.is_none());
        let deadline = Instant::now() + Duration::from_secs(1);
        early.wait_delivery(deadline).await?;
        early.publish()?;
        assert_eq!(runtime.expected().unwrap().sequence, 2);
        first.wait_delivery(deadline).await?;
        first.publish()?;
        assert!(early.complete());
        assert!(runtime.complete());
        Ok(())
    }

    #[tokio::test]
    async fn stale_previews_yield_to_the_current_request() -> Result<()> {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        runtime.push_stream(schedule(), true)?;
        let read = runtime
            .plan_early_reply(4, ReplyOrder::IndependentRead)
            .unwrap();
        let fifo = runtime.plan_early_reply(4, ReplyOrder::Fifo).unwrap();
        let first = runtime.admit(1)?;
        assert!(runtime.claim_early_reply(read)?.is_none());
        let deadline = Instant::now() + Duration::from_secs(1);
        first.wait_delivery(deadline).await?;
        first.publish()?;
        assert!(runtime.claim_early_reply(fifo)?.is_none());
        let ordered = runtime.admit(4)?;
        ordered.wait_delivery(deadline).await?;
        ordered.publish()?;
        assert!(runtime.complete());
        Ok(())
    }

    #[tokio::test]
    async fn competing_message_batch_leaves_a_previewed_request_available() -> Result<()> {
        use EventKind::*;
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        let mut events = schedule();
        events[0].source.kind = Message;
        events[3].source.kind = Message;
        events.extend([
            event(7, 7, Request, None),
            event(8, 7, ResponseEndStarted, None),
            event(9, 7, ResponseEnd, Some(8)),
        ]);
        runtime.push_stream(events, true)?;
        let plan = runtime.plan_early_reply(7, ReplyOrder::Fifo).unwrap();
        let batch = runtime.reserve_message_batch(&[1, 4])?;
        assert!(runtime.claim_early_reply(plan)?.is_none());
        batch.publish_prefix(2)?;
        let ordered = runtime.admit(7)?;
        ordered
            .wait_delivery(Instant::now() + Duration::from_secs(1))
            .await?;
        ordered.publish()?;
        assert!(runtime.complete());
        Ok(())
    }

    #[tokio::test]
    async fn early_previews_recheck_timers_registered_before_reservation() -> Result<()> {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        runtime.push_stream(schedule(), true)?;
        let _pending = runtime.pending(128)?;
        let mut request_changes = runtime.subscribe_requests();
        let plan = || runtime.plan_early_reply(4, ReplyOrder::Fifo).unwrap();
        let read = plan();
        let gate = runtime.hold_learned_timer(2).unwrap();
        assert!(runtime.claim_early_reply(read)?.is_none());
        drop(gate);
        assert!(request_changes.has_changed()?);
        request_changes.borrow_and_update();

        let read = plan();
        let wait = runtime
            .register_source_timer(false, None, |_| Ok(4))?
            .unwrap();
        assert!(runtime.claim_early_reply(read)?.is_none());
        drop(wait);
        assert!(request_changes.has_changed()?);

        let read = plan();
        let _later = runtime.hold_learned_timer(9).unwrap();
        let early = runtime.claim_early_reply(read)?.unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        early.wait_delivery(deadline).await?;
        early.publish()?;
        let first = runtime.admit(1)?;
        first.wait_delivery(deadline).await?;
        first.publish()?;
        assert!(runtime.complete());
        Ok(())
    }

    #[tokio::test]
    async fn admitted_fifo_preview_yields_when_its_output_reaches_the_frontier() -> Result<()> {
        use EventKind::*;
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        runtime.push_stream(
            vec![
                event(1, 1, Request, None),
                event(2, 2, Request, None),
                event(3, 2, ResponseEndStarted, None),
                event(4, 2, ResponseEnd, Some(3)),
                event(5, 1, ResponseEndStarted, None),
                event(6, 1, ResponseEnd, Some(5)),
            ],
            true,
        )?;
        let first = runtime.admit(1)?;
        let plan = first.plan_admitted_early_reply(ReplyOrder::Fifo).unwrap();
        let second = runtime.admit(2)?;
        let deadline = Instant::now() + Duration::from_secs(1);
        second.wait_delivery(deadline).await?;
        second.publish()?;
        assert!(!first.reserve_admitted_early_reply(plan)?);
        first.wait_delivery(deadline).await?;
        first.publish()?;
        assert!(runtime.complete());
        Ok(())
    }

    #[tokio::test]
    async fn dropped_early_claim_does_not_advance_past_an_unwritten_request() -> Result<()> {
        let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
        runtime.push_stream(schedule(), true)?;
        let early = runtime
            .claim_early_reply(
                runtime
                    .plan_early_reply(4, ReplyOrder::IndependentRead)
                    .unwrap(),
            )?
            .unwrap();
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

        let candidate_gated = SequenceRuntime::streaming_session(fast, [4]);
        candidate_gated.push_stream(schedule(), true)?;
        assert!(
            candidate_gated
                .plan_early_reply(4, ReplyOrder::StalledRead)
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
