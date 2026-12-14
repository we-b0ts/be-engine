//! Integrity checks for the independently progressing primary exchanges.

mod scheduler;

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, ensure};
use traffic_model::observation::{
    RequestScope,
    timer::{SourceTimerEvent, TimerTransition},
};
use traffic_model::session::SessionEvent;
use uuid::Uuid;

#[derive(Default, PartialEq, Eq)]
enum Phase {
    #[default]
    AwaitingSource,
    Starting,
    Ready,
    Stopping,
    Exited,
}

#[derive(Default)]
pub(super) struct SessionCapture {
    jobs: scheduler::Jobs,
    phase: Phase,
    ready: bool,
    known: HashSet<Uuid>,
    pending: HashMap<Uuid, Exchange>,
    timers: HashMap<Uuid, SourceTimerEvent>,
    timer_occurrences: HashMap<(RequestScope, String, String), u64>,
}

#[derive(Default)]
struct Exchange {
    next_part: Option<u64>,
    trailers: bool,
}

impl SessionCapture {
    pub(super) fn observe(&mut self, event: &SessionEvent) -> Result<()> {
        use SessionEvent::*;
        match event {
            SourceStart => self.transition(Phase::AwaitingSource, Phase::Starting)?,
            Ready => {
                self.transition(Phase::Starting, Phase::Ready)?;
                self.ready = true;
            }
            Stop => {
                ensure!(
                    matches!(self.phase, Phase::Starting | Phase::Ready),
                    "out-of-order Source session lifecycle"
                );
                self.phase = Phase::Stopping;
            }
            SourceExit { .. } => self.transition(Phase::Stopping, Phase::Exited)?,
            Scheduler { job } => {
                ensure!(
                    matches!(self.phase, Phase::Starting | Phase::Ready | Phase::Stopping)
                        && job.valid(),
                    "invalid scheduler event"
                );
                if let RequestScope::Case { case_id } = job.context.scope {
                    ensure!(
                        self.known.contains(&case_id),
                        "scheduler has no Source API case"
                    );
                }
                self.jobs.observe(job)?;
            }
            SourceTimer { timer } => self.timer(timer)?,
            PrimaryRequest { exchange, .. } => {
                ensure!(
                    matches!(self.phase, Phase::Starting | Phase::Ready),
                    "primary request is outside Source admission"
                );
                ensure!(self.known.insert(*exchange), "duplicate primary request");
                self.pending.insert(*exchange, Exchange::default());
            }
            PrimaryResponseHeaders { exchange, .. } => {
                let parts = &mut self.exchange(exchange)?.next_part;
                ensure!(parts.is_none(), "duplicate primary response headers");
                *parts = Some(1);
            }
            PrimaryResponsePart { exchange, part, .. } => {
                let exchange = self.exchange(exchange)?;
                ensure!(!exchange.trailers, "response part followed its trailers");
                let next = exchange
                    .next_part
                    .as_mut()
                    .context("response part preceded its headers")?;
                ensure!(*part == *next, "unordered primary response part");
                *next = next
                    .checked_add(1)
                    .context("too many primary response parts")?;
            }
            PrimaryResponseTrailers { exchange, .. } => {
                let state = self.exchange(exchange)?;
                ensure!(
                    state.next_part.is_some() && !state.trailers,
                    "out-of-order primary response trailers"
                );
                state.trailers = true;
            }
            PrimaryResponseEnd { exchange } => {
                ensure!(
                    self.exchange(exchange)?.next_part.is_some(),
                    "response end preceded its headers"
                );
                self.pending.remove(exchange);
            }
            PrimaryCancel { exchange, .. } => {
                self.exchange(exchange)?;
                self.pending.remove(exchange);
            }
        }
        Ok(())
    }

    fn timer(&mut self, timer: &SourceTimerEvent) -> Result<()> {
        ensure!(
            matches!(self.phase, Phase::Starting | Phase::Ready | Phase::Stopping),
            "timer event is outside the Source process lifetime"
        );
        ensure!(timer.is_valid(), "invalid Source timer identity");
        if let RequestScope::Case { case_id } = timer.context.scope {
            ensure!(
                self.known.contains(&case_id),
                "timer has no Source API case"
            );
        }
        let id = timer.context.operation_id;
        match timer.transition {
            TimerTransition::Register => {
                let last = self
                    .timer_occurrences
                    .entry((
                        timer.context.scope,
                        timer.site.clone(),
                        timer.stream.clone(),
                    ))
                    .or_default();
                ensure!(
                    last.checked_add(1) == Some(timer.occurrence) && !self.timers.contains_key(&id),
                    "duplicate or unordered Source timer registration"
                );
                *last = timer.occurrence;
                self.timers.insert(id, timer.clone());
            }
            TimerTransition::Wake | TimerTransition::Cancel => {
                let start = self.timers.get(&id).context("unregistered Source timer")?;
                ensure!(
                    start.context == timer.context
                        && start.site == timer.site
                        && start.stream == timer.stream
                        && start.occurrence == timer.occurrence,
                    "Source timer identity changed after registration"
                );
                self.timers.remove(&id);
            }
        }
        Ok(())
    }

    fn exchange(&mut self, id: &Uuid) -> Result<&mut Exchange> {
        self.pending
            .get_mut(id)
            .context("primary event has no active request")
    }

    fn transition(&mut self, previous: Phase, next: Phase) -> Result<()> {
        ensure!(
            self.phase == previous,
            "out-of-order Source session lifecycle"
        );
        self.phase = next;
        Ok(())
    }

    pub(super) fn complete(&self) -> bool {
        self.ready
            && self.phase == Phase::Exited
            && self.pending.is_empty()
            && self.timers.is_empty()
            && self.jobs.idle()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_failure_keeps_its_exit_evidence_without_sealing_complete_capture() {
        let mut capture = SessionCapture::default();
        capture.observe(&SessionEvent::SourceStart).unwrap();
        capture.observe(&SessionEvent::Stop).unwrap();
        capture
            .observe(&SessionEvent::SourceExit {
                status: Some(1),
                forced_by_recorder: false,
            })
            .unwrap();
        assert!(!capture.complete());
        assert!(capture.observe(&SessionEvent::Ready).is_err());
    }

    #[test]
    fn source_timer_must_resolve_under_its_registered_task() -> Result<()> {
        let mut capture = SessionCapture::default();
        capture.observe(&SessionEvent::SourceStart)?;
        capture.observe(&SessionEvent::Ready)?;
        let mut timer = SourceTimerEvent {
            context: traffic_model::observation::RequestObservation {
                scope: RequestScope::Process,
                task_id: Uuid::new_v4(),
                operation_id: Uuid::new_v4(),
            },
            site: "poll".into(),
            stream: "worker".into(),
            occurrence: 1,
            transition: TimerTransition::Register,
        };
        capture.observe(&SessionEvent::SourceTimer {
            timer: timer.clone(),
        })?;
        capture.observe(&SessionEvent::Stop)?;
        timer.transition = TimerTransition::Cancel;
        let mut incorrect = timer.clone();
        incorrect.context.task_id = Uuid::new_v4();
        assert!(
            capture
                .observe(&SessionEvent::SourceTimer { timer: incorrect })
                .is_err()
        );
        capture.observe(&SessionEvent::SourceTimer { timer })?;
        capture.observe(&SessionEvent::SourceExit {
            status: Some(0),
            forced_by_recorder: false,
        })?;
        assert!(capture.complete());
        Ok(())
    }
}
