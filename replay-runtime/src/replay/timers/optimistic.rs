//! A Target wait without a recorded anchor uses the advancing Source session clock.
use super::super::{ReplayProtocolSet, RuntimeState};
use super::transport::{Completion, FRAME_TIMEOUT, Outcome, Registration, read_frame, write_frame};
use anyhow::{Result, bail, ensure};
use serde::Serialize;
use std::{collections::VecDeque, sync::Arc};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWrite};
use tokio::sync::{Mutex, watch};
use tokio::time::timeout;
use traffic_replay::{SequenceRuntime, SourceTimerWait, SourceWakeWindow};

const RETAINED_WAKES: usize = 32;

#[derive(Clone, Debug, Serialize)]
pub(in crate::replay) struct OptimisticWake {
    site: String,
    stream: String,
    occurrence: u64,
    registered_seq: Option<u64>,
    registered_offset_micros: u64,
    delay_micros: u64,
    deadline_offset_micros: u64,
    wake_seq: u64,
    wake_offset_micros: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    wake_window: Option<SourceWakeWindow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stalled_request_micros: Option<u64>,
}

#[derive(Debug, Default)]
pub(in crate::replay) struct RecentWakes {
    optimistic: VecDeque<OptimisticWake>,
    planned: VecDeque<super::learned::PlannedWake>,
}

impl RecentWakes {
    pub(in crate::replay) fn all(&self) -> Vec<OptimisticWake> {
        self.optimistic.iter().cloned().collect()
    }

    pub(in crate::replay) fn near(
        &self,
        expected: traffic_replay::SourceEvent,
        reported_sequence: Option<u64>,
    ) -> Vec<OptimisticWake> {
        let through = reported_sequence.map_or(expected.sequence, |seq| seq.min(expected.sequence));
        let mut recent: Vec<_> = self
            .optimistic
            .iter()
            .rev()
            .filter(|wake| {
                wake.wake_seq <= through
                    && expected
                        .offset_micros
                        .checked_sub(wake.wake_offset_micros)
                        .is_some_and(|elapsed| elapsed <= 2_000_000)
            })
            .take(3)
            .cloned()
            .collect();
        recent.reverse();
        recent
    }

    fn push(&mut self, wake: OptimisticWake) {
        if self.optimistic.len() == RETAINED_WAKES {
            self.optimistic.pop_front();
        }
        self.optimistic.push_back(wake);
    }

    pub(super) fn push_planned(&mut self, wake: super::learned::PlannedWake) {
        if self.planned.len() == RETAINED_WAKES {
            self.planned.pop_front();
        }
        self.planned.push_back(wake);
    }

    pub(in crate::replay) fn planned_at(&self, seq: u64) -> Vec<super::learned::PlannedWake> {
        self.planned
            .iter()
            .rev()
            .filter(|wake| wake.wake_seq == seq)
            .take(3)
            .cloned()
            .collect()
    }
}

pub(super) struct Wait {
    pub(super) timer: SourceTimerWait,
    pub(super) scope: watch::Receiver<()>,
    pub(super) sequence: Arc<SequenceRuntime>,
    pub(super) delay_micros: u64,
    pub(super) reused_window: bool,
    pub(super) save_inference: bool,
}

pub(super) async fn drive<P: ReplayProtocolSet>(
    wait: Wait,
    request: &Registration,
    read: &mut (impl AsyncBufRead + Unpin),
    write: &mut (impl AsyncWrite + Unpin),
    state: &Arc<Mutex<RuntimeState<P>>>,
) -> Result<()> {
    let Wait {
        mut timer,
        mut scope,
        sequence,
        delay_micros,
        reused_window,
        save_inference,
    } = wait;
    tracing::debug!(
        site = %request.site,
        stream = %request.stream,
        occurrence = request.occurrence,
        registered_seq = timer.registered_after.map(|e| e.sequence),
        registered_offset_micros = timer.registered_after.map_or(0, |e| e.offset_micros),
        next_seq = timer.registered_before.map(|e| e.sequence),
        next_offset_micros = timer.registered_before.map(|e| e.offset_micros),
        delay_micros, deadline_offset_micros = timer.deadline_micros(),
        wake_window = ?timer.wake_window, reused_window,
        "registered optimistic timer"
    );
    let event = tokio::select! {
        biased;
        data = read.fill_buf() => {
            ensure!(data?.is_empty(), "unexpected frame before optimistic timer wake");
            if !save_inference {
                return Ok(());
            }
            return super::inference::record(state, &sequence, &scope, request, None, None).await;
        }
        result = timer.reached() => result,
        _ = scope.changed() => None,
    };
    let Some(event) = event else {
        ensure!(!sequence.failed(), "Replay timer session failed");
        if sequence.session_stopped() || sequence.complete() {
            return timeout(FRAME_TIMEOUT, write_frame(write, &Outcome::WallClock)).await?;
        }
        bail!("Replay timer scope ended before its deadline");
    };

    timeout(FRAME_TIMEOUT, write_frame(write, &Outcome::Wake)).await??;
    let wake = OptimisticWake {
        site: request.site.clone(),
        stream: request.stream.clone(),
        occurrence: request.occurrence,
        registered_seq: timer.registered_after.map(|e| e.sequence),
        registered_offset_micros: timer.registered_after.map_or(0, |e| e.offset_micros),
        delay_micros,
        deadline_offset_micros: timer.deadline_micros(),
        wake_seq: event.sequence,
        wake_offset_micros: event.offset_micros,
        wake_window: timer.wake_window,
        stalled_request_micros: timer
            .stalled_for()
            .map(|elapsed| elapsed.as_micros().try_into().unwrap_or(u64::MAX)),
    };
    tracing::debug!(?wake, "delivered optimistic timer wake");
    if let Some(session) = &mut state.lock().await.session_events
        && Arc::ptr_eq(&session.runtime, &sequence)
    {
        session.timer_wakes.push(wake);
    }
    let Completion::End = timeout(FRAME_TIMEOUT, read_frame(read)).await??;
    if reused_window || !save_inference {
        return Ok(());
    }
    super::inference::record(
        state,
        &sequence,
        &scope,
        request,
        Some(event.sequence),
        timer.wake_window,
    )
    .await
}
