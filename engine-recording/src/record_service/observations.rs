//! Collect Source-side application observations separately from wire replay.
use std::{
    os::unix::fs::{PermissionsExt, chown},
    path::{Path, PathBuf},
    time::Instant,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncWriteExt, BufWriter},
    net::UnixDatagram,
    sync::oneshot,
    task::JoinHandle,
};
use traffic_model::observation::local_cache::{LocalCacheEvent, SOURCE_OBSERVATIONS};
use traffic_model::observation::{RequestObservation, RequestScope, task::NamedTask};

use crate::{AppState, TRAFFIC_PROCESS_GID, TRAFFIC_PROCESS_UID};

#[cfg(test)]
mod tests;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Event {
    context: RequestObservation,
    kind: Kind,
    phase: Phase,
    monotonic_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_task_id: Option<uuid::Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_cache: Option<LocalCacheEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generated_value: Option<traffic_model::observation::generated::Sample>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    task_path: Option<String>,
}

impl Event {
    fn validate_generated(&self) -> Result<()> {
        ensure!(
            matches!(self.kind, Kind::GeneratedValue) == self.generated_value.is_some(),
            "generated_value requires exactly one input"
        );
        if let Some(sample) = &self.generated_value {
            ensure!(
                matches!(self.phase, Phase::Complete) && self.parent_task_id.is_none(),
                "generated_value requires phase complete and current task"
            );
            sample
                .validate()
                .with_context(|| "invalid generated input at Source")?;
        }
        Ok(())
    }

    fn validate_task(&self) -> Result<()> {
        if let Some(path) = &self.task_path {
            ensure!(
                matches!((&self.kind, &self.phase), (Kind::Task, Phase::Start)),
                "task path must be declared on a Source task start"
            );
            NamedTask {
                scope: self.context.scope,
                task_id: self.context.task_id,
                path: path.clone(),
            }
            .validate()?;
        }
        Ok(())
    }

    fn validate_local_cache(&self) -> Result<()> {
        ensure!(
            matches!(self.kind, Kind::LocalCache) == self.local_cache.is_some(),
            "LocalCache observation payload must be present only on LocalCache events"
        );
        if let Some(event) = &self.local_cache {
            ensure!(
                matches!(self.phase, Phase::Complete),
                "LocalCache observations must be completed operations"
            );
            event.validate()?;
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Task,
    Sleep,
    Wait,
    HttpIn,
    HttpOut,
    LocalCache,
    GeneratedValue,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Start,
    Complete,
    Error,
    Cancel,
    Timeout,
    CancelRequested,
}

#[derive(Serialize)]
struct Row {
    sequence: u64,
    received_offset_micros: u64,
    event: Event,
}

pub(super) struct Collector {
    path: PathBuf,
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<()>>,
}

impl Collector {
    pub(super) fn start(state: &AppState, runtime: &Path) -> Result<Self> {
        let path = runtime.join("observations.sock");
        let socket = UnixDatagram::bind(&path).context("bind Source observation socket")?;
        chown(&path, Some(TRAFFIC_PROCESS_UID), Some(TRAFFIC_PROCESS_GID))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o200))?;
        let file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(state.recorder().run_dir.join(SOURCE_OBSERVATIONS))?;
        let (stop, stopped) = oneshot::channel();
        let state = state.clone();
        let task = tokio::spawn(async move {
            receive(&state, socket, tokio::fs::File::from_std(file), stopped)
                .await
                .inspect_err(|error| {
                    state.fail_session_recording(format_args!("Source observations: {error:#}"))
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
            .context("Source event collector stopped unexpectedly")?
    }
}

async fn receive(
    state: &AppState,
    socket: UnixDatagram,
    file: tokio::fs::File,
    mut stopped: oneshot::Receiver<()>,
) -> Result<()> {
    let start = Instant::now();
    let mut output = BufWriter::new(file);
    let mut sequence = 0_u64;
    let mut bytes = [0_u8; 4096];
    loop {
        let size = tokio::select! {
            biased;
            received = socket.recv(&mut bytes) => received?,
            _ = &mut stopped => break,
        };
        ensure!(
            size < bytes.len(),
            "Source observation exceeds the frame limit"
        );
        let event: Event =
            serde_json::from_slice(&bytes[..size]).context("decode Source observation")?;
        event.validate_generated()?;
        event.validate_local_cache()?;
        event.validate_task()?;
        if let RequestScope::Case { case_id } = event.context.scope {
            ensure!(
                state.inner.session_ingress.has_admitted_case(case_id),
                "unknown Source observation Case {case_id}"
            );
        }
        ensure!(
            !event.context.task_id.is_nil() && !event.context.operation_id.is_nil(),
            "empty Source observation identity"
        );
        if matches!((&event.kind, &event.phase), (Kind::Task, Phase::Start))
            && (event.task_path.is_some() || event.parent_task_id.is_some())
        {
            state.recorder().capture.task_start(
                event.context,
                event.task_path.clone(),
                event.parent_task_id,
            )?;
        }
        sequence += 1;
        let mut row = serde_json::to_vec(&Row {
            sequence,
            received_offset_micros: start.elapsed().as_micros().try_into()?,
            event,
        })?;
        row.push(b'\n');
        ensure!(
            row.len() <= bytes.len(),
            "stored Source observation exceeds the frame limit"
        );
        output.write_all(&row).await?;
    }
    output.flush().await?;
    Ok(())
}
