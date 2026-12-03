//! Native output reservations and publication after successful wire I/O.
use super::*;

impl SequenceClaim {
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
                state.scheduler.finish_delivery(ticket, true)?;
                for _ in 1..count {
                    ticket = state
                        .scheduler
                        .reserve_delivery(self.0.dependency)?
                        .context("contiguous output reservation is unavailable")?;
                    state.scheduler.finish_delivery(ticket, true)?;
                }
                source.kind.is_terminal()
            }
            _ => anyhow::bail!("sequence output has no reserved wire delivery"),
        };
        let progressed = state.scheduler.previous() != previous;
        if progressed && self.0.runtime.tracks_progress() {
            state.record_progress();
        }
        *delivery = if terminal {
            Delivery::TerminalPublished(self.0.dependency)
        } else {
            Delivery::Waiting
        };
        delivery.refresh(&state.scheduler);
        let failed = state.scheduler.failed();
        let notifications = state.notifications(progressed);
        drop(state);
        drop(delivery);
        self.0.runtime.notify(notifications);
        ensure!(!failed, "wire receipt differs from the recorded output");
        Ok(())
    }
}
