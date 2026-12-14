//! Accept Source timer transitions and acknowledge their global sequence stamps.

use std::{
    os::unix::fs::{PermissionsExt, chown},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::oneshot,
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use traffic_model::{
    observation::timer::{MAX_SOURCE_TIMER_FRAME_BYTES, SourceTimerEvent},
    session::SessionEvent,
};

use crate::{AppState, TRAFFIC_PROCESS_GID, TRAFFIC_PROCESS_UID};
use traffic_model::observation::scheduler::{FRAME_LIMIT, SchedulerEvent};

const FRAME_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CLIENTS: usize = 64;

pub(super) struct Collector {
    path: PathBuf,
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<()>>,
}

impl Collector {
    pub(super) fn start(state: &AppState, runtime: &Path) -> Result<Self> {
        let path = runtime.join("source-timer.sock");
        let socket = UnixListener::bind(&path).context("bind Source timer socket")?;
        chown(&path, Some(TRAFFIC_PROCESS_UID), Some(TRAFFIC_PROCESS_GID))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o200))?;
        let (stop, stopped) = oneshot::channel();
        let state = state.clone();
        let task = tokio::spawn(async move {
            collect(&state, socket, stopped).await.inspect_err(|error| {
                state.fail_session_recording(format_args!(
                    "Source timer or scheduler events: {error:#}"
                ));
            })
        });
        Ok(Self { path, stop, task })
    }

    pub(super) fn socket_path(&self) -> &Path {
        &self.path
    }

    pub(super) async fn finish(self) -> Result<()> {
        let _ = self.stop.send(());
        self.task
            .await
            .context("Source timer collector task failed")?
    }
}

async fn collect(
    state: &AppState,
    socket: UnixListener,
    mut stop: oneshot::Receiver<()>,
) -> Result<()> {
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            _ = &mut stop => break,
            accepted = socket.accept(), if clients.len() < MAX_CLIENTS => {
                let (stream, _) = accepted.context("accept Source timer event")?;
                let state = state.clone();
                clients.spawn(async move {
                    timeout(FRAME_TIMEOUT, receive(&state, stream))
                        .await
                        .context("Source timer event timed out")?
                });
            }
            Some(result) = clients.join_next(), if !clients.is_empty() => result??,
        }
    }
    while let Some(result) = clients.join_next().await {
        result??;
    }
    Ok(())
}

async fn receive(state: &AppState, mut stream: UnixStream) -> Result<()> {
    let mut frame = Vec::new();
    BufReader::new(&mut stream)
        .take(FRAME_LIMIT as u64 + 1)
        .read_until(b'\n', &mut frame)
        .await?;
    ensure!(
        frame.len() <= FRAME_LIMIT && frame.pop() == Some(b'\n'),
        "invalid Source timer event frame"
    );
    let event = if let Some(payload) = frame.strip_prefix(b"scheduler ") {
        let job: Box<SchedulerEvent> = serde_json::from_slice(payload)?;
        ensure!(job.valid(), "invalid Source scheduler event");
        SessionEvent::Scheduler { job }
    } else {
        ensure!(
            frame.len() < MAX_SOURCE_TIMER_FRAME_BYTES,
            "oversized timer"
        );
        let timer: SourceTimerEvent = serde_json::from_slice(&frame)?;
        ensure!(timer.is_valid(), "invalid Source timer identity");
        SessionEvent::SourceTimer { timer }
    };
    let sequence = state.recorder().capture.session_event(event)?;
    stream.write_all(format!("{sequence}\n").as_bytes()).await?;
    Ok(())
}
