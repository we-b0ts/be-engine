//! Append verified Target timer outcomes alongside the private attempt report.
use std::{fs::File, io::Write, path::Path, sync::Arc};

use anyhow::{Context, Result};
use serde::Serialize;
use tokio::sync::{Mutex, watch};
use traffic_replay::{SequenceRuntime, SourceWakeWindow};

use super::super::{ReplayProtocolSet, RuntimeState};
use super::Registration;

#[derive(Debug)]
pub(in crate::replay) struct Journal(File);

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Decision {
    WakeAt(u64),
    Cancelled {
        after_seq: Option<u64>,
        before_seq: Option<u64>,
    },
}

#[derive(Serialize)]
struct Row<'a> {
    site: &'a str,
    stream: &'a str,
    occurrence: u64,
    consumed_through: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    wake_window: Option<SourceWakeWindow>,
    #[serde(flatten)]
    decision: Decision,
}

impl Journal {
    pub(in crate::replay) async fn prepare(report: &Path) -> Result<Self> {
        let stem = report
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("replay-report");
        let path = report.with_file_name(format!("{stem}-inferred-timers.jsonl"));
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(parent)
                .await
                .context("create timer evidence directory")?;
        }
        match tokio::fs::remove_file(&path).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("clear stale inferred timer decisions"),
        }
        let file = tokio::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .await
            .context("create inferred timer decisions")?;
        Ok(Self(file.into_std().await))
    }

    fn append(
        &mut self,
        registration: &Registration,
        decision: Decision,
        wake_window: Option<SourceWakeWindow>,
    ) -> Result<()> {
        let mut line = serde_json::to_vec(&Row {
            site: &registration.site,
            stream: &registration.stream,
            occurrence: registration.occurrence,
            consumed_through: registration.consumed_through,
            wake_window,
            decision,
        })?;
        line.push(b'\n');
        // One unbuffered append per completed wait makes the verified prefix
        // readable even if Replay stops before final report publication.
        self.0
            .write_all(&line)
            .context("append inferred timer decision")
    }
}

pub(super) async fn record<P: ReplayProtocolSet>(
    state: &Mutex<RuntimeState<P>>,
    sequence: &Arc<SequenceRuntime>,
    scope: &watch::Receiver<()>,
    request: &Registration,
    wake_at: Option<u64>,
    wake_window: Option<SourceWakeWindow>,
) -> Result<()> {
    let mut state = state.lock().await;
    if state.finalized_at.is_some()
        || state.target_session_stopped
        || scope.has_changed().unwrap_or(true)
    {
        return Ok(());
    }
    let Some(session) = state
        .session_events
        .as_mut()
        .filter(|s| Arc::ptr_eq(&s.runtime, sequence))
    else {
        return Ok(());
    };
    let Some(journal) = &mut session.timer_decisions else {
        return Ok(());
    };
    let progress = sequence.progress();
    if progress.failed || progress.complete || sequence.session_stopped() {
        return Ok(());
    }
    let decision = match wake_at {
        Some(seq) => Decision::WakeAt(seq),
        None => Decision::Cancelled {
            after_seq: progress.last_sequence,
            before_seq: progress.expected.map(|e| e.sequence),
        },
    };
    if let Err(error) = journal.append(request, decision, wake_window) {
        session.fail_engine(None, &format!("write inferred timer evidence: {error:#}"));
        return Err(error);
    }
    Ok(())
}
