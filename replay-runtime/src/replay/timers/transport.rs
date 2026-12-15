use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use traffic_model::observation::task;

use super::super::{FAST_CASE_TIMEOUT, ReplayProtocolSet, RuntimeState};
use super::{Lease, TimerEventKind, plan::valid_name};

pub(super) const FRAME_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_FRAME_BYTES: usize = 4096;
const MAX_HANDSHAKES: usize = 64;
const MAX_PENDING_WAITS: usize = 1024;

#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(Serialize))]
#[serde(deny_unknown_fields)]
pub(super) struct Registration {
    pub(super) version: u16,
    pub(super) case_id: String,
    pub(super) site: String,
    pub(super) stream: String,
    pub(super) occurrence: u64,
    pub(super) consumed_through: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) delay_micros: Option<u64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Request {
    Generated(super::super::session::generated::Request),
    Task(task::Registration),
    Timer(Registration),
    Clock(ClockRequest),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClockRequest {
    version: u16,
    clock: Clock,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Clock {
    Session,
}

#[derive(Serialize)]
struct ClockReading {
    unix_micros: i64,
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(Deserialize, PartialEq, Eq))]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Outcome {
    Wake,
    WallClock,
    Error { message: String },
}

#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Completion {
    End,
}

pub(in crate::replay) struct Listener {
    listener: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
}

impl Listener {
    pub(in crate::replay) fn bind(path: &Path) -> Result<Self> {
        let listener = UnixListener::bind(path)
            .with_context(|| format!("bind Replay timer socket {}", path.display()))?;
        let metadata = fs::symlink_metadata(path)?;
        let bound = Self {
            listener,
            path: path.to_owned(),
            identity: (metadata.dev(), metadata.ino()),
        };
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(bound)
    }

    pub(in crate::replay) async fn run<P: ReplayProtocolSet>(
        self,
        state: Arc<Mutex<RuntimeState<P>>>,
    ) -> Result<()> {
        let mut clients = JoinSet::new();
        let handshakes = Arc::new(Semaphore::new(MAX_HANDSHAKES));
        let pending = Arc::new(Semaphore::new(MAX_PENDING_WAITS));
        loop {
            tokio::select! {
                accepted = async {
                    let handshake = handshakes.clone().acquire_owned().await?;
                    let (stream, _) = self.listener.accept().await.context("accept Replay timer client")?;
                    anyhow::Ok((stream, handshake))
                } => {
                    let (stream, handshake) = accepted?;
                    clients.spawn(serve(stream, state.clone(), handshake, pending.clone()));
                }
                result = clients.join_next(), if !clients.is_empty() => {
                    if let Some(Err(error)) = result {
                        tracing::warn!(%error, "Replay timer client task failed");
                    }
                }
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path)
            .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == self.identity)
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

async fn serve<P: ReplayProtocolSet>(
    stream: UnixStream,
    state: Arc<Mutex<RuntimeState<P>>>,
    handshake: OwnedSemaphorePermit,
    pending: Arc<Semaphore>,
) {
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    let result = serve_wait(&mut read, &mut write, &state, handshake, pending).await;
    if let Err(error) = result {
        tracing::debug!(%error, "Replay timer wait ended early");
        let outcome = Outcome::Error {
            message: error.to_string(),
        };
        let _ = timeout(FRAME_TIMEOUT, write_frame(&mut write, &outcome)).await;
    }
}

async fn serve_wait<P: ReplayProtocolSet>(
    read: &mut (impl AsyncBufRead + Unpin),
    write: &mut (impl AsyncWrite + Unpin),
    state: &Arc<Mutex<RuntimeState<P>>>,
    handshake: OwnedSemaphorePermit,
    pending: Arc<Semaphore>,
) -> Result<()> {
    let request = match timeout(FRAME_TIMEOUT, read_frame(read)).await?? {
        Request::Timer(request) => request,
        Request::Generated(request) => {
            let input = {
                let mut locked = state.lock().await;
                let session = locked
                    .session_events
                    .as_mut()
                    .context("generated input requires an active session")?;
                session
                    .generated
                    .take(request)
                    .inspect_err(|error| session.fail(None, None, &error.to_string()))?
            };
            let delivered = timeout(FRAME_TIMEOUT, write_frame(write, &input))
                .await
                .context("generated input delivery timed out")
                .and_then(std::convert::identity);
            if delivered.is_err()
                && let Some(session) = state.lock().await.session_events.as_mut()
            {
                session.fail(None, None, "generated input delivery failed");
            }
            return delivered;
        }
        Request::Clock(ClockRequest {
            version,
            clock: Clock::Session,
        }) => {
            ensure!(version == 1, "unsupported Replay clock protocol version");
            let unix_micros = {
                let locked = state.lock().await;
                let session = locked
                    .session_events
                    .as_ref()
                    .context("no active Source session")?;
                locked
                    .timers
                    .recorded
                    .wall_time(session.runtime.elapsed_source_micros())?
            };
            return timeout(
                FRAME_TIMEOUT,
                write_frame(write, &ClockReading { unix_micros }),
            )
            .await?;
        }
        Request::Task(request) => {
            ensure!(
                request.version == 1,
                "unsupported Replay task protocol version"
            );
            super::super::session::task_paths::register(&mut *state.lock().await, &request.task)?;
            drop(handshake);
            return timeout(
                FRAME_TIMEOUT,
                write_frame(write, &task::Acknowledgement::Registered),
            )
            .await?;
        }
    };
    ensure!(
        request.version == 1,
        "unsupported Replay timer protocol version"
    );
    ensure!(
        valid_name(&request.case_id)
            && valid_name(&request.site)
            && valid_name(&request.stream)
            && request.occurrence != 0,
        "invalid Replay timer registration"
    );
    let mut locked = state.lock().await;
    let recorded = {
        if let Some(sequence) = locked
            .session_events
            .as_ref()
            .map(|session| session.runtime.clone())
        {
            match locked.timers.recorded.claim(&request, &sequence) {
                Ok(wait) => wait.map(|wait| (wait, sequence)),
                Err(error) => {
                    if let Some(session) = &mut locked.session_events {
                        session.fail(None, None, &error.to_string());
                    }
                    return Err(error);
                }
            }
        } else {
            None
        }
    };
    if let Some((wait, sequence)) = recorded {
        drop(locked);
        drop(handshake);
        let result = async {
            let _permit = pending
                .try_acquire_owned()
                .context("too many pending Target timers")?;
            wait.drive(&sequence, read, write).await
        }
        .await;
        if let Err(error) = &result {
            let mut state = state.lock().await;
            if let Some(session) = &mut state.session_events {
                let at = sequence
                    .progress()
                    .last_sequence
                    .filter(|&last| last >= wait.register)
                    .map_or(wait.register, |_| wait.finish);
                session.fail(Some(at), None, &error.to_string());
            }
        }
        return result;
    }
    let case_wait = locked.session_events.is_some() && is_case_scope(&request.case_id);
    let case_clock = case_wait && locked.timers.uses_case_clock(&request.site);
    if case_wait && !case_clock {
        drop(locked);
        return timeout(FRAME_TIMEOUT, write_frame(write, &Outcome::WallClock)).await?;
    }
    let (lease, learned, optimistic, _pending_wait, managed_session) = {
        let mut state = locked;
        let sequence = timer_sequence(&state, &request.case_id, &request.site);
        if sequence.as_ref().is_some_and(|seq| seq.session_stopped()) {
            drop(state);
            return timeout(FRAME_TIMEOUT, write_frame(write, &Outcome::WallClock)).await?;
        }
        ensure!(
            sequence.is_some()
                && state.finalized_at.is_none()
                && !state.target_session_stopped
                && !state.async_case_quiescing(),
            "Replay timer requires a live active Case"
        );
        let epoch = state.admission_epoch;
        let lease = state.timers.register(&request, epoch, sequence.clone())?;
        let action = if lease.is_none() && state.session_events.is_some() && !case_clock {
            state.timers.plan.session_action(&request)?
        } else {
            None
        };
        let allow_stall_wake = state.timers.allows_stall_wake(&request.site);
        let (learned, cached_window) = match action {
            Some(super::learned::Action::InferredWake { window, .. })
                if request.delay_micros.is_some() =>
            {
                (None, window.filter(|_| allow_stall_wake))
            }
            Some(action) => (
                Some(super::learned::Wait::new(
                    sequence.clone().expect("live timer sequence"),
                    state.timers.changed.subscribe(),
                    action,
                )),
                None,
            ),
            None => (None, None),
        };
        let optimistic = if lease.is_none()
            && learned.is_none()
            && let (Some(delay), Some(seq)) = (request.delay_micros, sequence)
            && (delay != 0
                || cached_window.is_some()
                || state.timers.has_reviewed_delay(&request.site))
        {
            let owner = case_clock
                .then(|| uuid::Uuid::parse_str(&request.case_id))
                .transpose()?;
            seq.register_source_timer_for_case(owner, allow_stall_wake, cached_window, |offset| {
                state.timers.reviewed_delay(&request, delay, offset)
            })?
            .map(|timer| super::optimistic::Wait {
                timer,
                scope: state.timers.changed.subscribe(),
                sequence: seq,
                delay_micros: delay,
                reused_window: cached_window.is_some(),
                save_inference: !case_clock,
            })
        } else {
            None
        };
        if lease.is_none() && learned.is_none() && optimistic.is_none() {
            drop(state);
            return timeout(FRAME_TIMEOUT, write_frame(write, &Outcome::WallClock)).await?;
        }
        // Long Source waits cannot occupy handshake capacity: a later short
        // wait may be the operation that lets the Source timeline advance.
        let Ok(permit) = pending.try_acquire_owned() else {
            let reason =
                format!("Replay timer exceeds the limit of {MAX_PENDING_WAITS} pending waits");
            if let Some(session) = &mut state.session_events {
                session.fail_engine(None, &reason);
            }
            bail!(reason);
        };
        (
            lease,
            learned,
            optimistic,
            permit,
            state.session_events.is_some(),
        )
    };
    drop(handshake);
    if let Some(wait) = learned {
        return wait.drive(&request, read, write, state).await;
    }
    let Some(mut lease) = lease else {
        let wait = optimistic.expect("wait was scheduled on the Source clock");
        return super::optimistic::drive(wait, &request, read, write, state).await;
    };

    let wait = drive(&mut lease, read, write, state);
    // A healthy managed Session can take longer than a single Case to reach
    // an anchor. Its no-progress watchdog and scope lifetime bound the wait.
    let result = if managed_session {
        wait.await
    } else {
        match timeout(FAST_CASE_TIMEOUT, wait).await {
            Ok(result) => result,
            Err(_) => Err(anyhow::anyhow!("Replay timer wait timed out")),
        }
    };
    if result.is_err() {
        let mut state = state.lock().await;
        if state.admission_epoch == lease.epoch {
            let _ = state.timers.record(&lease, TimerEventKind::Cancelled);
        }
    }
    result
}

async fn drive<P: ReplayProtocolSet>(
    lease: &mut Lease,
    read: &mut (impl AsyncBufRead + Unpin),
    write: &mut (impl AsyncWrite + Unpin),
    state: &Arc<Mutex<RuntimeState<P>>>,
) -> Result<()> {
    if matches!(lease.step.anchor, super::Anchor::CancelBeforeEvent(_)) {
        tokio::select! {
            result = read.fill_buf() => {
                ensure!(result?.is_empty(), "unexpected frame for a Replay timer awaiting cancellation");
            }
            result = lease.scope_changed.changed() => {
                result?;
                if lease.sequence.session_stopped() {
                    return timeout(FRAME_TIMEOUT, write_frame(write, &Outcome::WallClock)).await?;
                }
                bail!("Replay timer scope ended before Target cancellation");
            }
        }
        let mut state = state.lock().await;
        ensure_live(&state, lease)?;
        return state.timers.record(lease, TimerEventKind::TargetCancelled);
    }
    loop {
        let frontier = {
            let mut state = state.lock().await;
            if lease.sequence.session_stopped() {
                drop(state);
                return timeout(FRAME_TIMEOUT, write_frame(write, &Outcome::WallClock)).await?;
            }
            ensure_live(&state, lease)?;
            let Some(frontier) = lease
                .sequence
                .wait_for_frontier(lease.step.anchor.sequence())
            else {
                ensure!(
                    lease.at_frontier()?,
                    "Replay timer anchor has an unexpected event kind"
                );
                state.timers.record(lease, TimerEventKind::Wake)?;
                break;
            };
            frontier
        };
        tokio::select! {
            _ = frontier.changed() => {}
            result = lease.scope_changed.changed() => { result?; }
            result = read.fill_buf() => {
                ensure!(result?.is_empty(), "unexpected Replay timer frame before wake");
                bail!("Target cancelled its timer wait");
            }
        }
    }

    timeout(FRAME_TIMEOUT, write_frame(write, &Outcome::Wake)).await??;
    let result: Completion = tokio::select! {
        result = timeout(FRAME_TIMEOUT, read_frame(read)) => result??,
        _ = lease.scope_changed.changed() => bail!("Replay timer Case ended before completion"),
    };
    match result {
        Completion::End => {
            let mut state = state.lock().await;
            ensure_live(&state, lease)?;
            lease
                .sequence
                .release_event_gate(lease.step.anchor.sequence())?;
            state.timers.record(lease, TimerEventKind::End)
        }
    }
}

fn ensure_live<P: ReplayProtocolSet>(state: &RuntimeState<P>, lease: &Lease) -> Result<()> {
    ensure!(
        state.admission_epoch == lease.epoch
            && timer_sequence(state, &lease.case_id, &lease.step.site)
                .is_some_and(|sequence| Arc::ptr_eq(&sequence, &lease.sequence))
            && state.finalized_at.is_none()
            && !state.target_session_stopped
            && !state.async_case_quiescing(),
        "Replay timer Case ended or changed"
    );
    Ok(())
}

fn timer_sequence<P: ReplayProtocolSet>(
    state: &RuntimeState<P>,
    scope: &str,
    site: &str,
) -> Option<Arc<traffic_replay::SequenceRuntime>> {
    if let Some(session) = &state.session_events {
        return (scope == super::super::session::TIMER_SCOPE
            || is_case_scope(scope) && state.timers.uses_case_clock(site))
        .then(|| session.runtime.clone());
    }
    (state.active_case_id.as_deref() == Some(scope))
        .then(|| state.active_sequence.clone())
        .flatten()
}

fn is_case_scope(scope: &str) -> bool {
    uuid::Uuid::parse_str(scope).is_ok()
}

pub(super) async fn read_frame<T: DeserializeOwned>(
    reader: &mut (impl AsyncBufRead + Unpin),
) -> Result<T> {
    let mut frame = Vec::new();
    reader
        .take(MAX_FRAME_BYTES as u64 + 1)
        .read_until(b'\n', &mut frame)
        .await?;
    ensure!(
        frame.len() <= MAX_FRAME_BYTES,
        "Replay timer frame is too large"
    );
    ensure!(
        frame.pop() == Some(b'\n'),
        "Replay timer peer closed without a complete frame"
    );
    serde_json::from_slice(&frame).context("invalid Replay timer frame")
}

pub(super) async fn write_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    value: &impl Serialize,
) -> Result<()> {
    let mut frame = serde_json::to_vec(value)?;
    ensure!(
        frame.len() < MAX_FRAME_BYTES,
        "Replay timer frame is too large"
    );
    frame.push(b'\n');
    stream.write_all(&frame).await?;
    Ok(())
}
