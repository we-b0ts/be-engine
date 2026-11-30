//! Keep early replies in the normal delivery and cancellation lifecycle.
use super::*;
use crate::early_reply::EarlyReply;

impl SequenceRuntime {
    pub(crate) fn plan_early_reply(
        &self,
        dependency: u64,
        can_cross: impl FnMut(SourceEvent) -> bool,
    ) -> Option<EarlyReply> {
        if !self.streaming || self.fast_gap_cap.is_none() {
            return None;
        }
        let state = self.state.lock().expect("sequence runtime poisoned");
        if state.message_batch_reserved {
            return None;
        }
        state.scheduler.plan_early_reply(dependency, can_cross)
    }

    pub(crate) fn claim_early_reply(self: &Arc<Self>, plan: EarlyReply) -> Result<SequenceClaim> {
        let mut state = self.state.lock().expect("sequence runtime poisoned");
        ensure!(
            !state.message_batch_reserved && !state.target_exited,
            "Source frontier cannot accept an early reply"
        );
        let cap = self
            .fast_gap_cap
            .context("early replies require fast Replay")?;
        let not_before = state.event_due(plan.start, Some(cap));
        let source = plan.receipt;
        let ticket = state.scheduler.reserve_early_reply(plan)?;
        Ok(SequenceClaim(Arc::new(Claim {
            runtime: self.clone(),
            dependency: source.dependency_sequence,
            delivery: Mutex::new(Delivery::Reserved {
                ticket,
                source,
                after_target_exit: false,
                not_before,
            }),
        })))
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
        let plan = runtime.plan_early_reply(4, |_| true).unwrap();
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
        let early = runtime.claim_early_reply(runtime.plan_early_reply(4, |_| true).unwrap())?;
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
        assert!(gated.plan_early_reply(4, |_| true).is_none());

        let timed = SequenceRuntime::streaming_session(None, []);
        timed.push_stream(schedule(), true)?;
        assert!(timed.plan_early_reply(4, |_| true).is_none());

        let driver = SequenceRuntime::streaming_session(fast, []);
        let mut events = schedule();
        events[4] = event(5, 0, EventKind::SessionReady, None);
        events[5] = event(6, 4, EventKind::ResponseEndStarted, None);
        events.push(event(7, 4, EventKind::ResponseEnd, Some(6)));
        driver.push_stream(events, true)?;
        assert!(driver.plan_early_reply(4, |_| true).is_none());

        let incomplete = SequenceRuntime::streaming_session(fast, []);
        let mut events = schedule();
        let receipt = events.pop().unwrap();
        incomplete.push_stream(events, false)?;
        assert!(incomplete.plan_early_reply(4, |_| true).is_none());
        incomplete.push_stream(vec![receipt], true)?;
        assert!(incomplete.plan_early_reply(4, |_| true).is_some());
        Ok(())
    }
}
