//! Bounded control exchange for globally ordered primary events.

use std::{path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::Mutex,
};

use super::E2eEventSessionProgress;
use crate::{
    replay::control::MAX_CONTROL_BYTES,
    value_contract::{identities::IdentityPair, response_constraints::validate_pair_count},
};

// A bounded failure can contain both timer samples and several arrivals.
// This is a read limit. The small persistent acknowledgement allocates on demand.
const REPLY_LIMIT: usize = 64 * 1024;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(super) struct ResponseValues {
    pub(super) identities: Vec<IdentityPair>,
    pub(super) inferences: traffic_contract::compare::InferenceTrace,
    pub(super) findings: Vec<traffic_session_findings::Finding>,
}

#[derive(Clone)]
pub(super) struct SessionControl {
    socket: std::path::PathBuf,
    ordered_events: Arc<Mutex<Option<Connection>>>,
}

struct Connection {
    stream: BufReader<UnixStream>,
    frame: Vec<u8>,
    reply: Vec<u8>,
}

#[derive(Deserialize)]
struct Reply {
    ok: bool,
    error: Option<String>,
    #[serde(default)]
    keep_alive: bool,
    session_events: Option<Box<E2eEventSessionProgress>>,
    targets: Option<Vec<Option<String>>>,
}

impl Reply {
    fn require_success(&self) -> Result<()> {
        ensure!(
            self.ok,
            "{}",
            self.error
                .as_deref()
                .unwrap_or("Replay event control command was rejected")
        );
        Ok(())
    }
}

#[derive(Serialize)]
struct Query<T> {
    command: &'static str,
    #[serde(flatten)]
    arguments: T,
}

#[derive(Serialize)]
struct Empty {}

#[derive(Serialize)]
struct EventRequest<'a> {
    command: &'static str,
    sequence: u64,
    keep_alive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_case_id: Option<uuid::Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity_pairs: Option<&'a [IdentityPair]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_inferences: Option<&'a traffic_contract::compare::InferenceTrace>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deferred_response: Option<bool>,
}

impl EventRequest<'_> {
    fn new(command: &'static str, sequence: u64) -> Self {
        Self {
            command,
            sequence,
            keep_alive: true,
            response_case_id: None,
            identity_pairs: None,
            policy_inferences: None,
            deferred_response: None,
        }
    }
}

impl SessionControl {
    pub(super) fn new(socket: std::path::PathBuf) -> Self {
        Self {
            socket,
            ordered_events: Default::default(),
        }
    }

    pub(super) async fn from_session(path: &Path) -> Result<Self> {
        let raw = tokio::fs::read(path)
            .await
            .context("read Replay session identity")?;
        #[derive(Deserialize)]
        struct Identity {
            control_socket: std::path::PathBuf,
        }
        let session: Identity = serde_json::from_slice(&raw)?;
        ensure!(
            session.control_socket.is_absolute(),
            "Replay session has no absolute control socket"
        );
        Ok(Self::new(session.control_socket))
    }

    pub(super) async fn wait(
        &self,
        sequence: u64,
        response_case: Option<uuid::Uuid>,
    ) -> Result<()> {
        // Replay enforces a rolling no-progress deadline while the driver
        // independently checks control socket health with session_status.
        let mut event = EventRequest::new("session_wait", sequence);
        event.response_case_id = response_case;
        self.ordered_event(event, None).await
    }

    pub(super) async fn wait_before_dependency(&self, sequence: u64) -> Result<()> {
        #[derive(Serialize)]
        struct Boundary {
            sequence: u64,
            before_dependency_request: bool,
        }
        let reply = self
            .query(
                "session_wait",
                Boundary {
                    sequence,
                    before_dependency_request: true,
                },
                None,
            )
            .await?;
        reply.require_success()?;
        ensure!(
            reply
                .session_events
                .is_none_or(|events| events.failure.is_none()),
            "Replay ended while a primary request awaited its dependency boundary"
        );
        Ok(())
    }

    pub(super) async fn commit(&self, sequence: u64) -> Result<()> {
        self.commit_response(sequence, &ResponseValues::default())
            .await
    }

    pub(super) async fn commit_response(
        &self,
        sequence: u64,
        response: &ResponseValues,
    ) -> Result<()> {
        let mut request = EventRequest::new("session_commit", sequence);
        if !response.identities.is_empty() {
            validate_pair_count(&response.identities)?;
            request.identity_pairs = Some(&response.identities);
        }
        if !response.inferences.is_empty() {
            request.policy_inferences = Some(&response.inferences);
        }
        request.deferred_response = (!response.findings.is_empty()).then_some(true);
        self.ordered_event(request, Some(COMMAND_TIMEOUT)).await
    }

    pub(super) async fn fail(&self, sequence: u64, error: &anyhow::Error) -> Result<()> {
        #[derive(Serialize)]
        struct Report<'a> {
            sequence: u64,
            reason: String,
            #[serde(skip_serializing_if = "Option::is_none")]
            response_context: Option<&'a crate::primary_protocol::assertion::ResponseBlocker>,
        }
        let report = Report {
            sequence,
            reason: super::short_error(error),
            response_context: error.downcast_ref(),
        };
        let reply = self
            .query("session_fail", report, Some(COMMAND_TIMEOUT))
            .await?;
        ensure!(
            reply
                .session_events
                .is_some_and(|events| events.failure.is_some()),
            "Replay did not retain the event failure"
        );
        Ok(())
    }

    pub(super) async fn status(&self) -> Result<E2eEventSessionProgress> {
        let reply = self
            .query("session_status", Empty {}, Some(COMMAND_TIMEOUT))
            .await?;
        if !reply
            .session_events
            .as_ref()
            .is_some_and(|events| events.failure.is_some())
        {
            reply.require_success()?;
        }
        Ok(*reply
            .session_events
            .context("Replay did not return Session progress")?)
    }

    pub(super) async fn publish_policy_inference_preview(&self) -> Result<()> {
        self.query(
            "session_policy_inference_preview",
            Empty {},
            Some(COMMAND_TIMEOUT),
        )
        .await?
        .require_success()
    }

    /// Query the dependency runtime after the Session has reached this request.
    /// Missing values stay unbound and must not establish an identity pair.
    pub(super) async fn uuid_references(&self, keys: &[&str]) -> Result<Vec<Option<String>>> {
        #[derive(Serialize)]
        struct References<'a> {
            keys: &'a [&'a str],
        }
        let reply = self
            .query(
                "session_uuid_references",
                References { keys },
                Some(COMMAND_TIMEOUT),
            )
            .await?;
        reply.require_success()?;
        let targets = reply.targets.context("missing UUID reference reply")?;
        ensure!(
            targets.len() == keys.len()
                && targets
                    .iter()
                    .flatten()
                    .all(|id| id.len() == 36 && uuid::Uuid::parse_str(id).is_ok()),
            "invalid UUID reference reply"
        );
        Ok(targets)
    }

    async fn query(
        &self,
        command: &'static str,
        arguments: impl Serialize,
        timeout: Option<Duration>,
    ) -> Result<Reply> {
        let (reply, _) = self
            .exchange_frame(command, &Query { command, arguments }, timeout, None)
            .await?;
        Ok(reply)
    }

    async fn ordered_event(
        &self,
        request: EventRequest<'_>,
        timeout: Option<Duration>,
    ) -> Result<()> {
        let mut connection = self.ordered_events.lock().await;
        let (reply, stream) = self
            .exchange_frame(request.command, &request, timeout, connection.take())
            .await?;
        if reply.keep_alive {
            *connection = Some(stream);
        }
        reply.require_success()
    }

    async fn exchange_frame(
        &self,
        command: &str,
        request: &impl Serialize,
        timeout: Option<Duration>,
        connection: Option<Connection>,
    ) -> Result<(Reply, Connection)> {
        let started = tokio::time::Instant::now();
        let mut connection = tokio::time::timeout_at(started + COMMAND_TIMEOUT, async {
            let mut connection = match connection {
                Some(connection) => connection,
                None => Connection {
                    stream: BufReader::new(UnixStream::connect(&self.socket).await?),
                    frame: Vec::new(),
                    reply: Vec::new(),
                },
            };
            connection.frame.clear();
            serde_json::to_writer(&mut connection.frame, request)?;
            ensure!(
                connection.frame.len() < MAX_CONTROL_BYTES,
                "Replay control request exceeds its limit"
            );
            connection.frame.push(b'\n');
            connection
                .stream
                .get_mut()
                .write_all(&connection.frame)
                .await?;
            Ok::<_, anyhow::Error>(connection)
        })
        .await
        .with_context(|| format!("Replay event control send timed out ({command})"))??;
        let receive = async {
            connection.reply.clear();
            (&mut connection.stream)
                .take((REPLY_LIMIT + 1) as u64)
                .read_until(b'\n', &mut connection.reply)
                .await?;
            ensure!(
                connection.reply.len() <= REPLY_LIMIT,
                "Replay control reply exceeds its limit"
            );
            ensure!(
                connection.reply.ends_with(b"\n"),
                "incomplete Replay control reply ({command})"
            );
            let reply: Reply = serde_json::from_slice(&connection.reply)?;
            Ok(reply)
        };
        let reply = match timeout {
            Some(timeout) => tokio::time::timeout_at(started + timeout, receive)
                .await
                .with_context(|| format!("Replay event control timed out ({command})"))?,
            None => receive.await,
        }?;
        Ok((reply, connection))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[tokio::test]
    async fn primary_failure_transfers_known_locations_through_the_control_frame() -> Result<()> {
        use crate::primary_protocol::assertion::{ResponseBlocker, ResponseDifference};
        let temp = tempfile::tempdir()?;
        let socket = temp.path().join("control.sock");
        let listener = tokio::net::UnixListener::bind(&socket)?;
        let task = tokio::spawn(async move {
            let mut first = ResponseDifference::body_value_mismatch();
            first.pointer = "/bad".into();
            let second = ResponseDifference::exact_body_mismatch();
            let error =
                anyhow::Error::new(ResponseBlocker::from_differences(&[first, second]).unwrap())
                    .context("response end");
            SessionControl::new(socket).fail(42, &error).await
        });
        let (stream, _) = listener.accept().await?;
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await?;
        let frame = serde_json::from_str::<Value>(&line)?;
        assert_eq!(frame["command"], "session_fail");
        assert_eq!(frame["sequence"], 42);
        assert_eq!(frame["response_context"]["count"], 2);
        let locations = &frame["response_context"]["differences"];
        assert_eq!(
            locations[0],
            json!({"kind":"value_mismatch","pointer":"/bad"})
        );
        assert_eq!(
            locations[1],
            json!({"kind":"exact_body_mismatch","pointer":"$body"})
        );
        let reply = json!({"ok":false,"session_events":{"matched":41,"complete":false,"failure":{"reported_sequence":42}}});
        stream
            .get_mut()
            .write_all(format!("{reply}\n").as_bytes())
            .await?;
        task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn driver_accepts_a_complete_failure_and_rejects_large_or_incomplete_frames() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let socket = temp.path().join("control.sock");
        let listener = tokio::net::UnixListener::bind(&socket)?;
        let driver = tokio::spawn(async move {
            let control = SessionControl::new(socket);
            let status = control.status().await?;
            assert_eq!(status.failure.unwrap()["reason"], "mismatch");
            for reason in ["incomplete", "exceeds", "bad command"] {
                let error = control.status().await.unwrap_err();
                assert!(error.to_string().contains(reason), "{error:#}");
            }
            Ok::<_, anyhow::Error>(())
        });
        let evidence = json!({"ok":false, "session_events":{
            "complete":false, "matched":4, "failure":{"reason":"mismatch",
            "request_context":{"arrivals":vec!["a".repeat(2200);8]}}
        }});
        let large = format!("{evidence}\n");
        assert!(large.len() > 16 * 1024);
        for frame in [
            large,
            evidence.to_string(),
            format!("{}\n", "X".repeat(REPLY_LIMIT)),
            format!("{}\n", json!({"ok":false,"error":"bad command"})),
        ] {
            let (stream, _) = listener.accept().await?;
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await?;
            stream.get_mut().write_all(frame.as_bytes()).await?;
        }
        driver.await??;
        Ok(())
    }

    #[tokio::test]
    async fn session_status_preserves_streaming_totals_and_failure_evidence() {
        let temp = tempfile::tempdir().unwrap();
        let socket = temp.path().join("control.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let driver = tokio::spawn(async move {
            let control = SessionControl::new(socket);
            for (total, complete, has_failure) in [
                (None, false, false),
                (None, false, true),
                (Some(2), true, false),
            ] {
                let status = control.status().await.unwrap();
                assert_eq!(status.total, total);
                assert_eq!(status.complete, complete);
                assert_eq!(status.failure.is_some(), has_failure);
                assert_eq!(status.matched, 2);
            }
        });
        for (total, complete, failure) in [
            (None, false, None),
            (
                None,
                false,
                Some(json!({"reported_sequence": 10, "reason": "invalid Source row"})),
            ),
            (Some(2), true, None),
        ] {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut request = String::new();
            stream.read_line(&mut request).await.unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&request).unwrap(),
                json!({"command":"session_status"})
            );
            let mut reply = serde_json::to_vec(&json!({
                "ok": failure.is_none(),
                "session_events": {
                    "matched": 2, "total": total, "complete": complete, "expected": null,
                    "last_sequence": 9, "failure": failure,
                },
            }))
            .unwrap();
            reply.push(b'\n');
            stream.get_mut().write_all(&reply).await.unwrap();
        }
        driver.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn session_wait_allows_replay_to_keep_advancing_before_the_next_driver_event() {
        let temp = tempfile::tempdir().unwrap();
        let socket = temp.path().join("control.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let driver = tokio::spawn(async move { SessionControl::new(socket).wait(50, None).await });

        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut frame = String::new();
        stream.read_line(&mut frame).await.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&frame).unwrap(),
            json!({"command":"session_wait","sequence":50,"keep_alive":true})
        );
        tokio::time::advance(COMMAND_TIMEOUT * 2).await;
        assert!(!driver.is_finished());
        stream
            .get_mut()
            .write_all(b"{\"ok\":true}\n")
            .await
            .unwrap();
        driver.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn ordered_events_reuse_an_acknowledged_control_connection() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let socket = temp.path().join("control.sock");
        let listener = tokio::net::UnixListener::bind(&socket)?;
        let driver = tokio::spawn(async move {
            let control = SessionControl::new(socket);
            control.wait(19, None).await?;
            control.commit(19).await?;
            control.wait(20, None).await
        });

        let (stream, _) = listener.accept().await?;
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        for (command, sequence) in [
            ("session_wait", 19),
            ("session_commit", 19),
            ("session_wait", 20),
        ] {
            line.clear();
            tokio::time::timeout(COMMAND_TIMEOUT, stream.read_line(&mut line)).await??;
            assert_eq!(
                serde_json::from_str::<Value>(&line)?,
                json!({"command": command, "sequence": sequence, "keep_alive": true})
            );
            stream
                .get_mut()
                .write_all(b"{\"ok\":true,\"keep_alive\":true}\n")
                .await?;
        }
        driver.await??;
        Ok(())
    }
}
