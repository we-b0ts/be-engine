//! Play settled waits from the same recording at their verified Source boundary.
use std::{collections::BTreeMap, sync::Arc};

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWrite};
use tokio::sync::{Mutex, watch};
use tokio::time::timeout;
use traffic_replay::{LearnedTimerGate, SequenceRuntime, SourceWakeWindow};

use super::super::{ReplayProtocolSet, RuntimeState};
use super::{
    Registration,
    plan::valid_name,
    transport::{Completion, FRAME_TIMEOUT, Outcome, read_frame, write_frame},
};

/// Borrowed string lookups keep repeated waits on the same stream inexpensive.
#[derive(Debug)]
pub(super) struct Index<T>(BTreeMap<String, BTreeMap<String, BTreeMap<u64, T>>>);

impl<T> Default for Index<T> {
    fn default() -> Self {
        Self(BTreeMap::new())
    }
}

impl<T> Index<T> {
    pub(super) fn insert(
        &mut self,
        site: &str,
        stream: &str,
        occurrence: u64,
        value: T,
    ) -> Option<T> {
        self.0
            .entry(site.to_owned())
            .or_default()
            .entry(stream.to_owned())
            .or_default()
            .insert(occurrence, value)
    }

    pub(super) fn get(&self, request: &Registration) -> Option<&T> {
        self.0
            .get(&request.site)?
            .get(&request.stream)?
            .get(&request.occurrence)
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cancelled {
    after_seq: Option<u64>,
    before_seq: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    site: String,
    stream: String,
    occurrence: u64,
    consumed_through: u64,
    wake_at: Option<u64>,
    wake_window: Option<SourceWakeWindow>,
    cancelled: Option<Cancelled>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    WakeAt(u64),
    InferredWake {
        wake_at: u64,
        window: Option<SourceWakeWindow>,
    },
    AwaitCancellation,
}

impl Action {
    fn wake_sequence(self) -> Option<u64> {
        match self {
            Self::WakeAt(seq) | Self::InferredWake { wake_at: seq, .. } => Some(seq),
            Self::AwaitCancellation => None,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(try_from = "Vec<Row>")]
pub(super) struct Learned {
    entries: Index<(u64, Action)>,
}

impl TryFrom<Vec<Row>> for Learned {
    type Error = anyhow::Error;
    fn try_from(rows: Vec<Row>) -> Result<Self> {
        Self::from_rows(rows, false)
    }
}

impl Learned {
    pub(super) fn inferred<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        Self::from_rows(Vec::<Row>::deserialize(decoder)?, true).map_err(serde::de::Error::custom)
    }

    fn from_rows(rows: Vec<Row>, inferred: bool) -> Result<Self> {
        let mut learned = Self::default();
        for row in rows {
            ensure!(
                valid_name(&row.site) && valid_name(&row.stream) && row.occurrence > 0,
                "invalid learned Replay timer key"
            );
            let action = match (row.wake_at, row.cancelled, row.wake_window) {
                (Some(seq), None, window) if seq > 0 && inferred => {
                    if let Some(window) = window {
                        window.validate()?;
                    }
                    Action::InferredWake {
                        wake_at: seq,
                        window,
                    }
                }
                (Some(seq), None, None) if seq > 0 => Action::WakeAt(seq),
                (None, Some(bounds), None)
                    if bounds.after_seq != Some(0)
                        && bounds.before_seq != Some(0)
                        && bounds
                            .after_seq
                            .zip(bounds.before_seq)
                            .is_none_or(|(after, before)| after < before) =>
                {
                    Action::AwaitCancellation
                }
                _ => bail!("learned Replay timer needs one valid wake_at or cancellation interval"),
            };
            ensure!(
                learned
                    .entries
                    .insert(
                        &row.site,
                        &row.stream,
                        row.occurrence,
                        (row.consumed_through, action)
                    )
                    .is_none(),
                "duplicate learned Replay timer occurrence"
            );
        }
        Ok(learned)
    }
    pub(super) fn remove(&mut self, site: &str, stream: &str, occurrence: u64) {
        if let Some(stream) = self
            .entries
            .0
            .get_mut(site)
            .and_then(|streams| streams.get_mut(stream))
        {
            stream.remove(&occurrence);
        }
    }

    pub(super) fn wake_sequences(&self) -> impl Iterator<Item = u64> + '_ {
        self.entries
            .0
            .values()
            .flat_map(|streams| streams.values())
            .flat_map(|occurrences| occurrences.values())
            .filter_map(|(_, action)| action.wake_sequence())
    }

    pub(super) fn lookup(&self, request: &Registration) -> Result<Option<Action>> {
        let Some(&(position, action)) = self.entries.get(request) else {
            return Ok(None);
        };
        ensure!(
            position == request.consumed_through,
            "learned Replay timer registered at a different input position"
        );
        Ok(Some(action))
    }

    pub(super) fn is_empty(&self) -> bool {
        self.entries.0.is_empty()
    }
}

#[derive(Clone, Debug, Serialize)]
pub(in crate::replay) struct PlannedWake {
    site: String,
    stream: String,
    occurrence: u64,
    planned_seq: u64,
    pub(super) wake_seq: u64,
    wake_offset_micros: u64,
}

pub(super) struct Wait {
    sequence: Arc<SequenceRuntime>,
    scope: watch::Receiver<()>,
    action: Action,
    _gate: Option<LearnedTimerGate>,
}

impl Wait {
    pub(super) fn new(
        sequence: Arc<SequenceRuntime>,
        scope: watch::Receiver<()>,
        action: Action,
    ) -> Self {
        let gate = action
            .wake_sequence()
            .and_then(|at| sequence.hold_learned_timer(at));
        Self {
            sequence,
            scope,
            action,
            _gate: gate,
        }
    }

    pub(super) async fn drive<P: ReplayProtocolSet>(
        mut self,
        request: &Registration,
        read: &mut (impl AsyncBufRead + Unpin),
        write: &mut (impl AsyncWrite + Unpin),
        state: &Arc<Mutex<RuntimeState<P>>>,
    ) -> Result<()> {
        let at = self.action.wake_sequence().unwrap_or(u64::MAX);
        tracing::debug!(site = %request.site, stream = %request.stream, occurrence = request.occurrence,
            learned = ?self.action, "reusing recorded timer decision");
        loop {
            ensure!(!self.sequence.failed(), "Replay timer session failed");
            if self.sequence.session_stopped() || self.sequence.complete() {
                return timeout(FRAME_TIMEOUT, write_frame(write, &Outcome::WallClock)).await?;
            }
            ensure!(!self.scope.has_changed()?, "learned timer scope ended");
            let Some(frontier) = self.sequence.wait_for_frontier(at) else {
                if self.sequence.session_stopped()
                    || self.sequence.complete()
                    || self.sequence.failed()
                {
                    continue;
                }
                break;
            };
            tokio::select! {
                biased;
                data = read.fill_buf() => {
                    ensure!(data?.is_empty(), "unexpected frame before learned timer wake");
                    return Ok(());
                }
                _ = frontier.changed() => {}
                result = self.scope.changed() => {
                    result?;
                    ensure!(self.sequence.session_stopped(), "learned timer scope ended");
                }
            }
        }
        tracing::debug!(planned_seq = at, current_seq = ?self.sequence.expected().map(|e| e.sequence),
            "delivering learned Replay timer wake");
        let frontier = self.sequence.expected();
        timeout(FRAME_TIMEOUT, write_frame(write, &Outcome::Wake)).await??;
        if let Some(event) = frontier
            && let Some(session) = &mut state.lock().await.session_events
            && Arc::ptr_eq(&session.runtime, &self.sequence)
        {
            session.timer_wakes.push_planned(PlannedWake {
                site: request.site.clone(),
                stream: request.stream.clone(),
                occurrence: request.occurrence,
                planned_seq: at,
                wake_seq: event.sequence,
                wake_offset_micros: event.offset_micros,
            });
        }
        let Completion::End = timeout(FRAME_TIMEOUT, read_frame(read)).await??;
        Ok(())
    }
}
