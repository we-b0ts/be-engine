//! Match logical jobs at driver boundaries. Framework storage never reaches Target.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    os::unix::fs::PermissionsExt,
    path::Path,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    time::timeout,
};
use traffic_model::observation::{
    RequestScope,
    scheduler::{Action, FRAME_LIMIT, Outcome, SchedulerEvent, Trigger},
};
use uuid::Uuid;

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Register {
        name: String,
        trigger: Trigger,
        payload: Value,
    },
    Submit {
        name: String,
        case_id: Option<Uuid>,
        parent: Option<Uuid>,
        id: String,
        payload: Value,
        delay_ms: u64,
    },
    Claim {
        kinds: Vec<String>,
    },
    Finish {
        token: String,
        status: Outcome,
        result: Value,
    },
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Reply<'a> {
    Ok,
    Job {
        id: &'a str,
        name: &'a str,
        payload: &'a Value,
        attempt: u32,
        case_id: Option<Uuid>,
        token: Uuid,
    },
    Stop,
}

impl Request {
    fn early_ack(&self) -> bool {
        matches!(
            self,
            Self::Register { .. }
                | Self::Submit {
                    case_id: None,
                    parent: None,
                    ..
                }
        )
    }
}

struct Pending {
    request: Request,
    stream: UnixStream,
}
impl Pending {
    async fn send(&mut self, reply: Reply<'_>) -> Result<()> {
        let mut bytes = serde_json::to_vec(&reply)?;
        bytes.push(b'\n');
        self.stream.write_all(&bytes).await?;
        Ok(())
    }
}
struct Submission {
    target: String,
    scope: RequestScope,
    name: String,
    payload: Value,
}

pub(super) struct Scheduler {
    incoming: tokio::sync::mpsc::Receiver<Result<Pending>>,
    listener: tokio::task::JoinHandle<()>,
    pending: VecDeque<Pending>,
    submitted: HashMap<(String, u32), Submission>,
    running: HashMap<(String, u32), (Uuid, String, RequestScope)>,
    registered: HashMap<String, Value>,
}

impl Scheduler {
    pub(super) fn bind(path: &Path) -> Result<Self> {
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o622))?;
        // Registrations may precede the next driver event. Acknowledge receipt
        // immediately, then validate at the recorded registration boundary.
        let (send, incoming) = tokio::sync::mpsc::channel(256);
        let listener = tokio::spawn(async move {
            loop {
                let next = Self::read(&listener).await;
                let failed = next.is_err();
                if send.send(next).await.is_err() || failed {
                    break;
                }
            }
        });
        Ok(Self {
            incoming,
            listener,
            pending: Default::default(),
            submitted: Default::default(),
            running: Default::default(),
            registered: Default::default(),
        })
    }

    async fn receive(&mut self) -> Result<()> {
        ensure!(
            self.pending.len() < 4096,
            "too many pending scheduler requests"
        );
        self.pending.push_back(
            self.incoming
                .recv()
                .await
                .context("scheduler listener stopped")??,
        );
        Ok(())
    }

    async fn read(listener: &UnixListener) -> Result<Pending> {
        let (mut stream, _) = listener.accept().await?;
        let mut frame = Vec::new();
        timeout(
            Duration::from_secs(5),
            BufReader::new(&mut stream)
                .take(FRAME_LIMIT as u64 + 1)
                .read_until(b'\n', &mut frame),
        )
        .await??;
        ensure!(
            frame.len() <= FRAME_LIMIT && frame.pop() == Some(b'\n'),
            "invalid scheduler request frame"
        );
        let request = serde_json::from_slice(&frame)?;
        let mut item = Pending { request, stream };
        // A process may synchronously register or enqueue before serving HTTP.
        // Validate those operations in Source order even if Ready comes first.
        if item.request.early_ack() {
            item.send(Reply::Ok).await?;
        }
        Ok(item)
    }

    async fn take(&mut self, predicate: impl Fn(&Request) -> bool) -> Result<Pending> {
        loop {
            if let Some(i) = self.pending.iter().position(|x| predicate(&x.request)) {
                return Ok(self.pending.remove(i).unwrap());
            }
            self.receive().await?;
        }
    }

    pub(super) async fn apply(&mut self, job: &SchedulerEvent, limit: Duration) -> Result<()> {
        let action = match job.action {
            Action::Register { .. } => "register",
            Action::Submit { .. } => "submit",
            Action::Start { .. } => "start",
            Action::Finish { .. } => "finish",
            Action::Revoke { .. } => "revoke",
        };
        match timeout(limit, self.step(job)).await {
            Ok(result) => result.with_context(|| format!("scheduler {action} {}", job.name)),
            Err(_) => bail!(
                "scheduler {action} {} {:?} timed out; {} pending Target requests",
                job.name,
                job.context.scope,
                self.pending.len()
            ),
        }
    }

    async fn step(&mut self, job: &SchedulerEvent) -> Result<()> {
        let name = &job.name;
        let scope = job.context.scope;
        let case_id = match scope {
            RequestScope::Case { case_id } => Some(case_id),
            RequestScope::Process => None,
        };
        match &job.action {
            Action::Register { trigger, payload } => {
                let item = self
                    .take(|r| matches!(r,Request::Register{name:n,..} if n==name))
                    .await?;
                let Request::Register {
                    trigger: t,
                    payload: p,
                    ..
                } = item.request
                else {
                    unreachable!()
                };
                ensure!(
                    trigger == &t && payload == &p,
                    "schedule trigger or payload differs: expected {trigger:?}, received {t:?}"
                );
                ensure!(
                    self.registered.insert(name.clone(), p).is_none(),
                    "duplicate schedule"
                );
            }
            Action::Submit {
                id,
                attempt,
                periodic,
                delay_ms,
                payload,
            } => {
                let key = (id.clone(), *attempt);
                let target = if *periodic {
                    ensure!(
                        case_id.is_none() && self.registered.get(name) == Some(payload),
                        "unregistered periodic job or mismatched payload"
                    );
                    id.clone()
                } else if *attempt > 0 {
                    self.submitted
                        .get(&(id.clone(), attempt - 1))
                        .context("retry without prior attempt")?
                        .target
                        .clone()
                } else {
                    let parent = self.running.values().find_map(|(token, _, _)| {
                        (*token == job.context.task_id).then_some(*token)
                    });
                    let mut item = self
                        .take(|r| {
                            matches!(r,Request::Submit{name:n,case_id:c,parent:p,..}
                        if n==name && c==&case_id && *p==parent)
                        })
                        .await?;
                    let Request::Submit {
                        id,
                        delay_ms: actual,
                        payload: p,
                        ..
                    } = &item.request
                    else {
                        unreachable!()
                    };
                    ensure!(
                        p == payload && actual.abs_diff(*delay_ms) <= 1000,
                        "submission payload or delay differs"
                    );
                    let target = id.clone();
                    if !item.request.early_ack() {
                        item.send(Reply::Ok).await?;
                    }
                    target
                };
                ensure!(
                    self.submitted
                        .insert(
                            key,
                            Submission {
                                target,
                                scope,
                                name: name.clone(),
                                payload: payload.clone()
                            }
                        )
                        .is_none(),
                    "duplicate job submission"
                );
            }
            Action::Start {
                id,
                attempt,
                backlog,
                payload,
            } => {
                let key = (id.clone(), *attempt);
                if *backlog {
                    ensure!(
                        case_id.is_none() && !self.submitted.contains_key(&key),
                        "invalid pre-existing job"
                    );
                    self.submitted.insert(
                        key.clone(),
                        Submission {
                            target: id.clone(),
                            scope,
                            name: name.clone(),
                            payload: payload.clone(),
                        },
                    );
                }
                let sub = self
                    .submitted
                    .get(&key)
                    .context("job started without a submission")?;
                ensure!(
                    sub.scope == scope && sub.name == *name && sub.payload == *payload,
                    "job changed after submission"
                );
                let target = sub.target.clone();
                let mut item = self
                    .take(|r| matches!(r,Request::Claim{kinds} if kinds.iter().any(|n|n==name)))
                    .await?;
                let token = job.context.task_id;
                ensure!(
                    self.running
                        .insert(key, (token, name.clone(), scope))
                        .is_none(),
                    "duplicate job start"
                );
                item.send(Reply::Job {
                    id: &target,
                    name,
                    payload,
                    attempt: *attempt,
                    case_id,
                    token,
                })
                .await?;
            }
            Action::Finish {
                id,
                attempt,
                status,
                result,
            } => {
                let key = (id.clone(), *attempt);
                let (token, n, s) = self
                    .running
                    .remove(&key)
                    .context("job finished without start")?;
                ensure!(
                    token == job.context.task_id && n == *name && s == scope,
                    "job finish owner changed"
                );
                let mut item = self
                    .take(|r| matches!(r,Request::Finish{token:t,..} if t==&token.to_string()))
                    .await?;
                let Request::Finish {
                    status: actual,
                    result: value,
                    ..
                } = &item.request
                else {
                    unreachable!()
                };
                ensure!(
                    actual == status && value == result,
                    "job outcome differs: expected {status:?}, received {actual:?}"
                );
                item.send(Reply::Ok).await?;
                self.submitted.remove(&key);
            }
            Action::Revoke {
                id,
                attempt,
                backlog,
            } => {
                if *backlog {
                    let key = (id.clone(), *attempt);
                    ensure!(
                        scope == RequestScope::Process
                            && !self.submitted.contains_key(&key)
                            && !self.running.contains_key(&key),
                        "invalid backlog revocation"
                    );
                    return Ok(());
                }
                let sub = self
                    .submitted
                    .remove(&(id.clone(), *attempt))
                    .context("unknown revoked job")?;
                ensure!(sub.name == *name, "revoked job name differs");
            }
        }
        Ok(())
    }
    pub(super) async fn drain(&mut self) -> Result<()> {
        loop {
            self.receive().await?;
            self.stop().await?;
        }
    }

    pub(super) async fn stop(&mut self) -> Result<()> {
        // Like HTTP, work crossing Source Stop is outside verification from
        // this point on. Only known in-flight jobs may complete during drain.
        while let Ok(item) = self.incoming.try_recv() {
            self.pending.push_back(item?);
        }
        while let Some(mut item) = self.pending.pop_front() {
            match &item.request {
                Request::Claim { .. } => {
                    let _ = item.send(Reply::Stop).await;
                }
                Request::Finish { token, .. }
                    if self
                        .running
                        .values()
                        .any(|(t, _, _)| t.to_string() == *token) =>
                {
                    item.send(Reply::Ok).await?;
                }
                _ => bail!("unexpected Target scheduler operation"),
            }
        }
        Ok(())
    }
}

impl Drop for Scheduler {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

#[cfg(test)]
mod tests;
