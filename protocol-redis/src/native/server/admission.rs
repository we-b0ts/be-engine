//! Read independent commands ahead while a single writer owns RESP order.
use super::*;
use futures_util::{StreamExt, stream};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::Semaphore;
use traffic_model::observation::RequestObservation;

use crate::observation::{Prefix, require_resp2};

pub(super) const FIFO_DEPTH: usize = 256;

pub(super) async fn admit_in_wire_order(
    mut admissions: mpsc::Receiver<NativeFuture<'_, Pending>>,
    tx: mpsc::Sender<Pending>,
    disconnected: oneshot::Receiver<()>,
) -> Result<()> {
    let mut replies = stream::poll_fn(|cx| admissions.poll_recv(cx)).buffered(FIFO_DEPTH);
    tokio::select! {
        biased;
        Ok(()) = disconnected => Ok(()),
        result = async {
            while let Some(reply) = replies.next().await {
                tx.send(reply?)
                    .await
                    .map_err(|_| anyhow::anyhow!("Redis writer closed"))?;
            }
            Ok(())
        } => result,
    }
}

struct IncomingCommand {
    command: RedisCommand,
    observation: Option<RequestObservation>,
    size: usize,
    input: Box<dyn RequestInput>,
}

async fn read_command(
    reader: &mut crate::BufferedReader<impl AsyncRead + Unpin>,
    host: &dyn RequestHost,
) -> Result<Option<IncomingCommand>> {
    if reader.buffer.is_empty() {
        let mut first = [0];
        if reader.inner.read(&mut first).await? == 0 {
            return Ok(None);
        }
        reader.buffer.extend_from_slice(&first);
    }
    let input = host.begin_input().await?;
    let mut prefix = Prefix::default();
    loop {
        let Some(frame) = crate::read_frame(reader).await? else {
            prefix.finish()?;
            anyhow::bail!("Redis input closed during a frame");
        };
        let command = crate::redis_command(&frame.raw)?;
        if prefix.consume(&command)? {
            anyhow::ensure!(
                !prefix.scheduler(),
                "Target scheduler must use the Replay provider"
            );
            continue;
        }
        ensure!(
            !crate::builtins::redis_is_unsupported(&command),
            "Redis command mode is unavailable in native serving"
        );
        return Ok(Some(IncomingCommand {
            command,
            observation: prefix.take(),
            size: frame.raw.len(),
            input,
        }));
    }
}

async fn wait_written(last: &mut Option<oneshot::Receiver<()>>) -> Result<()> {
    if let Some(delivered) = last.take() {
        delivered
            .await
            .context("Redis writer stopped before completing a reply")?;
    }
    Ok(())
}

pub(super) async fn read_commands<'a>(
    mut reader: crate::BufferedReader<impl AsyncRead + Unpin>,
    host: &'a dyn RequestHost,
    session: &Mutex<Session>,
    tx: mpsc::Sender<NativeFuture<'a, Pending>>,
    disconnect: oneshot::Sender<()>,
) -> Result<()> {
    let capacity = Arc::new(Semaphore::new(traffic_contract::MAX_VALUE_BYTES));
    let mut last = None;
    loop {
        let next = read_command(&mut reader, host).await;
        let IncomingCommand {
            command,
            observation,
            size,
            input,
        } = match next {
            Ok(Some(next)) => next,
            Ok(None) if host.event_session() => {
                // Parked requests lose their client at EOF. The writer can
                // still finish replies that were already handed off to it.
                let _ = disconnect.send(());
                return Ok(());
            }
            end => {
                wait_written(&mut last).await?;
                return end.map(|_| ());
            }
        };
        let (mut metadata, anchor, serial) = {
            let session = session.lock().expect("Redis session");
            (
                session.metadata.clone(),
                session.subscriptions.anchors().into_iter().next(),
                session.watching || session.transaction,
            )
        };
        ensure!(
            metadata.version == 2,
            "Redis native serving currently requires RESP2"
        );
        if observation.is_some() {
            require_resp2(&command, metadata.version)?;
        }
        let fifo = host.event_session()
            && !serial
            && anchor.is_none()
            && crate::session_binding::pool_compatible(&command.name, &command.args);
        if !fifo {
            wait_written(&mut last).await?;
        }
        let permit = if fifo {
            ensure!(
                size <= traffic_contract::MAX_VALUE_BYTES,
                "Redis request exceeds the FIFO byte budget"
            );
            Some(
                capacity
                    .clone()
                    .acquire_many_owned(size.try_into()?)
                    .await?,
            )
        } else {
            None
        };
        let quit = command.name == "QUIT";
        let local = if anchor.is_none() || quit {
            crate::builtins::redis_builtin(
                &command,
                &mut metadata.version,
                &mut metadata.database,
                &mut metadata.username,
            )
        } else {
            None
        };
        let reply = if let Some(response) = local {
            Box::pin(async move { Ok(Reply::Local(response.into(), metadata)) })
                as NativeFuture<'a, Reply>
        } else {
            let request = Arc::new(RequestMessage {
                command: command.name.clone(),
                observation,
                args: command.args.iter().cloned().map(Bytes::from).collect(),
                resp_version: metadata.version,
                database: metadata.database,
                username: metadata.username,
            });
            let admission = if anchor.is_some() || crate::is_pubsub_command(&command.name) {
                host.execute_bound(request, anchor)
            } else if fifo {
                host.execute_fifo(request)
            } else {
                host.execute(request)
            };
            Box::pin(async move { Ok(Reply::Recorded(admission.await?)) })
        };
        let (written, delivered) = oneshot::channel();
        tx.send(Box::pin(async move {
            Ok(Pending {
                command,
                reply: reply.await?,
                written,
                _input: input,
                _capacity: permit,
            })
        }))
        .await
        .map_err(|_| anyhow::anyhow!("Redis admissions closed"))?;
        last = Some(delivered);
        if !fifo {
            wait_written(&mut last).await?;
        }
        if quit {
            return Ok(());
        }
    }
}
