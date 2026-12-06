//! Bounded pending requests wait on independently prepared Source scopes.
use crate::{EventKind, SequenceRuntime};
use anyhow::Result;
use std::sync::Arc;
use tokio::time::{Duration, Instant};

pub struct RequestWait {
    scopes: Vec<ScopeWait>,
    pending: Option<crate::PendingRequest>,
    bytes: usize,
    request_grace: Duration,
    managed_session: bool,
}

struct ScopeWait {
    runtime: Arc<SequenceRuntime>,
    changed: tokio::sync::watch::Receiver<u64>,
    case: bool,
    missing: Option<(u64, Instant)>,
}

#[derive(Clone, Copy)]
pub enum RequestWakeup {
    At(Instant),
    OnProgress,
}

impl RequestWakeup {
    pub(crate) fn limit(self, until: Instant) -> Self {
        Self::At(match self {
            Self::At(previous) => previous.min(until),
            Self::OnProgress => until,
        })
    }

    pub fn expired(self) -> bool {
        matches!(self, Self::At(until) if until <= Instant::now())
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MissingDependency {
    pub case_id: Option<String>,
    pub expected: crate::SourceEvent,
    pub ownership_revision: u64,
}

impl RequestWait {
    pub fn failed(&self) -> bool {
        self.scopes.iter().any(|scope| scope.runtime.failed())
    }

    pub(crate) fn stalled_read_retry_at(&self) -> Option<Instant> {
        self.scopes.first()?.runtime.stalled_read_retry_at()
    }
    pub fn new(
        scopes: impl IntoIterator<Item = (bool, Arc<SequenceRuntime>)>,
        bytes: usize,
    ) -> Option<Self> {
        Self::with_grace(scopes, bytes, Duration::from_millis(250))
    }

    pub fn with_grace(
        scopes: impl IntoIterator<Item = (bool, Arc<SequenceRuntime>)>,
        bytes: usize,
        request_grace: Duration,
    ) -> Option<Self> {
        let scopes: Vec<_> = scopes
            .into_iter()
            .map(|(case, runtime)| ScopeWait {
                changed: runtime.subscribe_requests(),
                runtime,
                case,
                missing: None,
            })
            .collect();
        (!scopes.is_empty()).then_some(Self {
            scopes,
            pending: None,
            bytes,
            request_grace,
            managed_session: false,
        })
    }

    pub fn for_session(
        runtime: Arc<SequenceRuntime>,
        bytes: usize,
        request_grace: Duration,
    ) -> Self {
        let mut waiter = Self::with_grace([(false, runtime)], bytes, request_grace)
            .expect("one managed Session scope");
        waiter.managed_session = true;
        waiter
    }

    pub fn reserve(&mut self) -> Result<()> {
        self.reserve_with(|| {})
    }

    pub(crate) fn reserve_with(&mut self, on_first_reservation: impl FnOnce()) -> Result<()> {
        if self.pending.is_none() {
            self.pending = Some(self.scopes[0].runtime.pending(self.bytes)?);
            on_first_reservation();
        }
        Ok(())
    }

    pub fn deadline(&mut self, overall: Instant) -> Option<RequestWakeup> {
        let default = if self.managed_session {
            // The Session driver owns the deadline while Replay delivers an
            // output or advances the Source plan. Only a missing request at
            // the frontier can start a request-specific grace period.
            RequestWakeup::OnProgress
        } else {
            RequestWakeup::At(overall)
        };
        let mut deadline = None;
        for scope in &mut self.scopes {
            if scope.runtime.failed() {
                return None;
            }
            let Some(expected) = scope.runtime.expected() else {
                if scope.runtime.is_streaming() && !scope.runtime.complete() {
                    deadline.get_or_insert(default);
                }
                continue;
            };
            let wakeup = deadline.get_or_insert(default);
            if expected.kind == EventKind::Request
                && !scope.runtime.event_is_gated(expected.sequence)
            {
                if scope
                    .missing
                    .as_ref()
                    .is_none_or(|(sequence, _)| *sequence != expected.sequence)
                {
                    scope.missing = Some((expected.sequence, Instant::now() + self.request_grace));
                }
                *wakeup = wakeup.limit(scope.missing.expect("missing request deadline").1);
            }
        }
        deadline
    }

    pub async fn wait(&mut self, deadline: RequestWakeup) -> bool {
        use futures_util::{StreamExt, stream::FuturesUnordered};
        let mut changed: FuturesUnordered<_> = self
            .scopes
            .iter_mut()
            .map(|scope| scope.changed.changed())
            .collect();
        match deadline {
            RequestWakeup::At(until) => matches!(
                tokio::time::timeout_at(until, changed.next()).await,
                Ok(Some(Ok(())))
            ),
            RequestWakeup::OnProgress => matches!(changed.next().await, Some(Ok(()))),
        }
    }

    pub fn diagnose(&self, revision: u64, case: Option<&str>) -> Vec<MissingDependency> {
        self.scopes
            .iter()
            .filter_map(|scope| {
                Some(MissingDependency {
                    case_id: scope.case.then_some(case).flatten().map(str::to_owned),
                    expected: scope.runtime.missing_request(revision)?,
                    ownership_revision: revision,
                })
            })
            .collect()
    }
}
