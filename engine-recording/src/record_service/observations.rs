//! Collect Source-side application observations separately from wire replay.
use std::{
    os::unix::fs::{PermissionsExt, chown},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use tokio::{
    io::{AsyncWriteExt, BufWriter},
    net::UnixDatagram,
    sync::oneshot,
    task::JoinHandle,
};
use traffic_model::observation::{
    RequestScope,
    generated::{Recorded, Reference},
    source::{Event, MAX_FRAME_BYTES, Row, SOURCE_OBSERVATIONS},
};

use crate::{AppState, TRAFFIC_PROCESS_GID, TRAFFIC_PROCESS_UID};

#[cfg(test)]
mod tests;

fn validate_generated(
    event: &Event,
    providers: &crate::protocols::DependencyProviders,
) -> Result<()> {
    event.validate_frame()?;
    if let Some(sample) = &event.generated_value {
        sample
            .validate(event.context.scope)
            .context("invalid generated input at Source")?;
        if let Recorded::Reference {
            reference: Reference::Request(reference),
            ..
        } = sample
        {
            let mut fields = providers.generated_fields(&reference.protocol)?;
            fields.register(&reference.selector)?;
        }
    }
    Ok(())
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
    let mut output = BufWriter::new(file);
    let mut sequence = 0_u64;
    let mut bytes = [0_u8; MAX_FRAME_BYTES];
    loop {
        let size = tokio::select! {
            biased;
            received = socket.recv(&mut bytes) => received?,
            _ = &mut stopped => break,
        };
        let received_offset_micros = state.recorder().capture.observation_offset_micros()?;
        ensure!(
            size < bytes.len(),
            "Source observation exceeds the frame limit"
        );
        let event: Event = serde_json::from_slice(&bytes[..size]).map_err(|err| {
            anyhow::anyhow!(
                "invalid Source observation {} at column {}",
                sequence + 1,
                err.column()
            )
        })?;
        validate_generated(&event, state.dependency_providers())
            .with_context(|| format!("invalid Source observation {}", sequence + 1))?;
        if let RequestScope::Case { case_id } = event.context.scope {
            ensure!(
                state.inner.session_ingress.has_admitted_case(case_id),
                "unknown Source observation Case {case_id}"
            );
        }
        if event.is_task_start() && (event.task_path.is_some() || event.parent_task_id.is_some()) {
            state.recorder().capture.task_start(
                event.context,
                event.task_path.clone(),
                event.parent_task_id,
            )?;
        }
        sequence += 1;
        let mut row = serde_json::to_vec(&Row {
            sequence,
            received_offset_micros: Some(received_offset_micros),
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
