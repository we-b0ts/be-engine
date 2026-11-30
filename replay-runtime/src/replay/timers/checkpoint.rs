//! A cancelled wait is verified after the primary response has been observed.
use super::super::{ReplayProtocolSet, RuntimeState};
use super::{TimerEventKind, Timers};
use anyhow::{Context, Result, bail};
use tokio::{
    sync::{Mutex, MutexGuard, watch},
    time::{Instant, timeout_at},
};

impl Timers {
    fn awaiting_cancellation(
        &self,
        sequence: u64,
        epoch: u64,
    ) -> Result<Option<watch::Receiver<()>>> {
        let Some(active) = self
            .active
            .as_ref()
            .filter(|active| active.cancel_checkpoints.contains(&sequence))
        else {
            return Ok(None);
        };
        match active.stages.get(&sequence) {
            // The competing result can win before Tokio polls the wait.
            None => Ok(None),
            Some(&(actual, TimerEventKind::TargetCancelled)) if actual == epoch => Ok(None),
            Some(&(actual, TimerEventKind::Start)) if actual == epoch => {
                Ok(Some(self.receipts.subscribe()))
            }
            _ => bail!("Target timer did not cancel at Source sequence {sequence}"),
        }
    }
}

pub(in crate::replay) async fn settle_cancellation<'a, P: ReplayProtocolSet>(
    mut state: MutexGuard<'a, RuntimeState<P>>,
    shared: &'a Mutex<RuntimeState<P>>,
    sequence: u64,
) -> Result<MutexGuard<'a, RuntimeState<P>>> {
    let mut deadline = None;
    while let Some(mut wait) = state
        .timers
        .awaiting_cancellation(sequence, state.admission_epoch)?
    {
        let until = *deadline.get_or_insert_with(|| {
            Instant::now()
                + state
                    .session_events
                    .as_ref()
                    .expect("timer checkpoint belongs to a Source session")
                    .no_progress_timeout
        });
        drop(state);
        timeout_at(until, wait.changed()).await.with_context(|| {
            format!("Target timer cancellation timed out at Source sequence {sequence}")
        })??;
        state = shared.lock().await;
    }
    Ok(state)
}
