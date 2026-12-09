//! Run the Target-only LocalCache control socket for a managed Replay.

mod plan;
#[cfg(test)]
mod tests;

use std::{
    collections::{HashMap, VecDeque},
    fs::{self, DirBuilder, Permissions},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::{Mutex, watch},
    task::{JoinHandle, JoinSet},
};
use traffic_model::observation::local_cache::{CacheReceipt, CacheReply, CacheRequest};
use uuid::Uuid;

use plan::{CacheKey, ExpectedOperation, Plan};

const MAX_FRAME_BYTES: usize = 4096;

pub(crate) struct ManagedCache {
    root: PathBuf,
    socket: PathBuf,
    service: Arc<Service>,
    listener: JoinHandle<()>,
}

impl ManagedCache {
    pub(crate) fn start(recording_root: &Path, timeout: Duration) -> Result<Option<Self>> {
        let plan = plan::load(recording_root)?;
        if plan.is_empty() {
            return Ok(None);
        }
        Self::bind(plan, timeout).map(Some)
    }

    fn bind(plan: Plan, timeout: Duration) -> Result<Self> {
        let root = Path::new("/tmp").join(format!("trp-cache-{}", Uuid::new_v4().simple()));
        DirBuilder::new().mode(0o700).create(&root)?;
        let socket = root.join("cache.sock");
        let listener = (|| {
            let listener = UnixListener::bind(&socket)?;
            fs::set_permissions(&socket, Permissions::from_mode(0o622))?;
            Ok::<_, anyhow::Error>(listener)
        })();
        let listener = match listener {
            Ok(listener) => listener,
            Err(error) => {
                remove_socket(&root, &socket);
                return Err(error.context("bind private LocalCache Replay socket"));
            }
        };
        let service = Arc::new(Service::new(plan, timeout));
        let task = tokio::spawn(Arc::clone(&service).serve(listener));
        Ok(Self {
            root,
            socket,
            service,
            listener: task,
        })
    }

    pub(crate) fn socket(&self) -> &Path {
        &self.socket
    }

    pub(crate) async fn verify(&self) -> Result<()> {
        self.service.verify().await
    }
}

impl Drop for ManagedCache {
    fn drop(&mut self) {
        self.listener.abort();
        remove_socket(&self.root, &self.socket);
    }
}

fn remove_socket(root: &Path, socket: &Path) {
    let _ = fs::remove_file(socket);
    let _ = fs::remove_dir(root);
}

struct Service {
    state: Mutex<State>,
    changed: watch::Sender<()>,
    timeout: Duration,
}

struct State {
    queues: HashMap<CacheKey, Queue>,
    failure: Option<String>,
}

struct Queue {
    events: VecDeque<ExpectedOperation>,
    in_flight: bool,
}

impl Service {
    fn new(plan: Plan, timeout: Duration) -> Self {
        let queues = plan
            .into_iter()
            .map(|(key, events)| {
                (
                    key,
                    Queue {
                        events,
                        in_flight: false,
                    },
                )
            })
            .collect();
        Self {
            state: Mutex::new(State {
                queues,
                failure: None,
            }),
            changed: watch::channel(()).0,
            timeout,
        }
    }

    async fn serve(self: Arc<Self>, listener: UnixListener) {
        let mut peers = JoinSet::new();
        loop {
            tokio::select! {
                incoming = listener.accept() => {
                    let (stream, _) = match incoming {
                        Ok(connection) => connection,
                        Err(error) => {
                            self.fail(format!("LocalCache Replay listener failed: {error}" )).await;
                            return;
                        }
                    };
                    let service = Arc::clone(&self);
                    peers.spawn(async move { service.connection(stream).await });
                }
                joined = peers.join_next(), if !peers.is_empty() => {
                    if let Some(Err(error)) = joined {
                        self.fail(format!("LocalCache Replay connection failed: {error}" )).await;
                    }
                }
            }
        }
    }

    async fn connection(&self, stream: UnixStream) {
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        let operation = async {
            let request: CacheRequest = read_frame(&mut reader).await?;
            request.validate()?;
            let key = CacheKey {
                name: request.name.clone(),
                digest: request.key_sha256.clone(),
            };
            let event = self.claim(&key, &request).await?;
            write_frame(
                &mut writer,
                &CacheReply::Granted {
                    operation: event.operation,
                },
            )
            .await?;
            let applied: CacheReceipt = read_frame(&mut reader).await?;
            ensure!(
                applied.applied,
                "Target could not apply recorded LocalCache operation {}",
                event.sequence
            );
            self.commit(&key, event.sequence).await
        };
        let result = tokio::time::timeout(self.timeout, operation)
            .await
            .context("LocalCache Replay operation timed out")
            .and_then(std::convert::identity);
        if let Err(error) = result {
            let reason = error.to_string();
            self.fail(reason.clone()).await;
            let _ = write_frame(&mut writer, &CacheReply::Rejected { reason }).await;
        }
    }

    async fn claim(&self, key: &CacheKey, request: &CacheRequest) -> Result<ExpectedOperation> {
        let mut changed = self.changed.subscribe();
        let matches = |event: &ExpectedOperation| {
            event.case_id == request.case_id && event.operation.request() == request.operation
        };
        loop {
            {
                let mut state = self.state.lock().await;
                ensure!(state.failure.is_none(), "LocalCache Replay has failed");
                let queue = state
                    .queues
                    .get_mut(key)
                    .context("unrecorded LocalCache key")?;
                let head = queue
                    .events
                    .front()
                    .context("extra Target LocalCache operation")?;
                if !queue.in_flight && matches(head) {
                    let granted = *head;
                    queue.in_flight = true;
                    return Ok(granted);
                }
                ensure!(
                    queue.events.iter().any(matches),
                    "Target LocalCache operation has no recorded match for cache {} (next observation {})",
                    request.name,
                    head.sequence
                );
            }
            changed.changed().await?;
        }
    }

    async fn commit(&self, key: &CacheKey, sequence: u64) -> Result<()> {
        let mut state = self.state.lock().await;
        let queue = state
            .queues
            .get_mut(key)
            .context("LocalCache reservation is missing")?;
        ensure!(
            queue.in_flight
                && queue
                    .events
                    .front()
                    .is_some_and(|event| event.sequence == sequence),
            "LocalCache reservation changed before acknowledgment"
        );
        queue.events.pop_front();
        queue.in_flight = false;
        self.changed.send_replace(());
        Ok(())
    }

    async fn fail(&self, reason: String) {
        let mut state = self.state.lock().await;
        if state.failure.is_none() {
            tracing::warn!(%reason, "LocalCache Replay failed");
            state.failure = Some(reason);
            self.changed.send_replace(());
        }
    }

    async fn verify(&self) -> Result<()> {
        let mut changed = self.changed.subscribe();
        let drained = async {
            loop {
                {
                    let state = self.state.lock().await;
                    if let Some(reason) = &state.failure {
                        anyhow::bail!("LocalCache Replay failed: {reason}");
                    }
                    if state.queues.values().all(|queue| queue.events.is_empty()) {
                        return Ok(());
                    }
                }
                changed.changed().await?;
            }
        };
        if let Ok(result) = tokio::time::timeout(self.timeout, drained).await {
            return result;
        }
        let state = self.state.lock().await;
        let first = state
            .queues
            .values()
            .filter_map(|queue| queue.events.front())
            .map(|event| event.sequence)
            .min();
        anyhow::bail!("LocalCache Replay left Source observations unconsumed (first: {first:?})")
    }
}

async fn read_frame<T: DeserializeOwned>(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
) -> Result<T> {
    let mut line = Vec::new();
    reader
        .take(MAX_FRAME_BYTES as u64 + 1)
        .read_until(b'\n', &mut line)
        .await?;
    ensure!(
        line.len() <= MAX_FRAME_BYTES && line.ends_with(b"\n"),
        "invalid LocalCache Replay frame length"
    );
    serde_json::from_slice(&line).context("decode LocalCache Replay frame")
}

async fn write_frame(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    value: &impl Serialize,
) -> Result<()> {
    let mut frame = serde_json::to_vec(value)?;
    ensure!(
        frame.len() < MAX_FRAME_BYTES,
        "LocalCache Replay frame is too large"
    );
    frame.push(b'\n');
    writer.write_all(&frame).await?;
    Ok(())
}
