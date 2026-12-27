//! Independently launched primary HTTP exchanges across one Source timeline.

mod references;
mod response;
#[cfg(test)]
mod tests;
mod websocket;

use std::{collections::HashMap, io::ErrorKind, path::Path};

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http_body_util::{BodyExt, Full};
use hyper::{Request, body::Incoming, client::conn::http1, header, http};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::{
    net::TcpStream,
    task::{JoinHandle, JoinSet},
    time::{Duration, Instant},
};
use traffic_model::{observation::CASE_ID_HEADER, session::ENGINE_SHUTDOWN_CANCEL_REASON};
use uuid::Uuid;

use super::super::model::ResolvedProjectConfig;
use super::{
    control::{ResponseValues, SessionControl},
    primary_dispatch::PrimaryDispatch,
};
use crate::request_headers::ReplayRequest;
use crate::{
    primary_protocol::assertion::ResponseAssertionRuntime, request_rules::RequestRuleRuntime,
};
use references::ResponseReferences;
use response::{Response, Verification, snapshot_headers};

const SOURCE_TIMESTAMP_HEADER: &str = "x-traffic-e2e-source-timestamp";

pub(super) struct Http<'a> {
    config: &'a ResolvedProjectConfig,
    source: &'a Path,
    rules: RequestRuleRuntime,
    assertions: ResponseAssertionRuntime,
    references: ResponseReferences,
    exchanges: HashMap<Uuid, Exchange>,
    detached_requests: JoinSet<()>,
    primary_dispatch: PrimaryDispatch,
    ready_probe_seen: bool,
}

impl<'a> Http<'a> {
    pub(super) fn new(
        config: &'a ResolvedProjectConfig,
        source: &'a Path,
        target_root: &Path,
        primary_dispatch: PrimaryDispatch,
    ) -> Result<Self> {
        let assertions = ResponseAssertionRuntime::load_for_session(&config.replay_policy)?;
        Ok(Self {
            config,
            source,
            rules: assertions.request_rules(target_root)?,
            assertions,
            references: ResponseReferences::default(),
            exchanges: HashMap::new(),
            detached_requests: JoinSet::new(),
            primary_dispatch,
            ready_probe_seen: false,
        })
    }

    pub(super) fn ready_probe_seen(&self) -> bool {
        self.ready_probe_seen
    }

    pub(super) fn require_dispatch_checkpoints_reached(&self) -> Result<()> {
        self.primary_dispatch.require_reached()
    }

    pub(super) async fn prepare(
        &self,
        protected: Value,
        exchange: Uuid,
        sequence: u64,
        control: &SessionControl,
    ) -> Result<PreparedRequest> {
        let sent_at = Utc::now();
        let input = ReplayRequest::from_owned(protected, self.source)?;
        let request = input.as_value();
        let mut outbound = crate::recorded_request::prepare_session_request(
            &self.config.target_http_origin,
            &input,
            &self.rules,
            sent_at,
        )
        .context("could not prepare recorded primary HTTP request")?;
        if request["_session_websocket"] == true {
            traffic_protocol_http::session_websocket::set_upgrade(outbound.headers_mut());
        }
        // A captured client header cannot supply Replay's Source clock.
        outbound.headers_mut().remove(SOURCE_TIMESTAMP_HEADER);
        outbound.headers_mut().remove(CASE_ID_HEADER);
        let aliases = self
            .references
            .rewrite_request(
                &mut outbound,
                control,
                request.get("uri").and_then(Value::as_str),
            )
            .await?;
        let headers = snapshot_headers(outbound.headers());
        if let Some(value) = aliases {
            outbound.headers_mut().insert(references::ALIASES, value);
        }
        outbound.headers_mut().insert(
            CASE_ID_HEADER,
            exchange
                .to_string()
                .parse()
                .expect("UUID is a header value"),
        );
        outbound.headers_mut().insert(
            "x-traffic-e2e-source-sequence",
            header::HeaderValue::from(sequence),
        );
        if let Some(timestamp) = source_timestamp_header(request) {
            outbound
                .headers_mut()
                .insert(SOURCE_TIMESTAMP_HEADER, timestamp);
        }
        Ok(PreparedRequest {
            request: input,
            outbound,
            headers,
            sent_at,
        })
    }

    pub(super) fn start(
        &mut self,
        id: Uuid,
        prepared: PreparedRequest,
        sequence: u64,
        control: &SessionControl,
    ) -> Result<()> {
        ensure!(
            !self.exchanges.contains_key(&id),
            "duplicate primary HTTP request"
        );
        let PreparedRequest {
            request,
            outbound,
            headers,
            sent_at,
        } = prepared;
        let probe = request.as_value()["_session_probe"].as_bool() == Some(true);
        let timeout = if probe {
            self.config.target_startup_timeout
        } else {
            self.config.target_request_timeout
        };
        let budget = ResponseBudget::new(timeout, probe);
        let dispatch_before = self.primary_dispatch.take(sequence);
        ensure!(
            dispatch_before.is_none() || !probe,
            "a readiness probe cannot use deferred dispatch"
        );
        let gate = dispatch_before.map(|before| (control.clone(), before));
        let deadline = budget.dispatch_deadline;
        let task = tokio::spawn(async move {
            if let Some((control, before)) = gate {
                control.wait_before_dependency(before).await?;
                tracing::info!(
                    sequence,
                    before,
                    "released recorded primary request for dispatch"
                );
            }
            request_target(outbound, deadline, probe).await
        });
        self.exchanges.insert(
            id,
            Exchange {
                request,
                headers,
                sent_at,
                budget,
                probe,
                dispatch_before,
                incoming: Some(task),
                response: None,
            },
        );
        Ok(())
    }

    pub(super) async fn headers(
        &mut self,
        id: Uuid,
        expected: Value,
    ) -> Result<Vec<traffic_session_findings::Finding>> {
        let exchange = self
            .exchanges
            .get_mut(&id)
            .context("response has no primary request")?;
        let incoming = exchange
            .incoming
            .take()
            .context("duplicate primary response headers")?;
        let mut response = join(incoming, &mut exchange.budget).await?;
        let actual = response.response.status().as_u16();
        let expected_status = expected["status"]
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .context("recorded primary response has no HTTP status")?;
        ensure!(
            expected_status == actual,
            crate::primary_protocol::assertion::ResponseBlocker::status(expected_status, actual)
        );
        if exchange.probe && actual == self.config.target_readiness_status {
            self.ready_probe_seen = true;
        }
        let limit = self.config.target_max_response_bytes;
        let socket = if actual == 101 {
            ensure!(
                exchange.request.as_value()["_session_websocket"] == true,
                "unexpected Target upgrade"
            );
            Some(
                exchange
                    .budget
                    .wait(websocket::ReplaySocket::open(
                        &exchange.headers,
                        &expected,
                        &mut response.response,
                        limit,
                    ))
                    .await
                    .context("Target WebSocket upgrade timed out")??,
            )
        } else {
            None
        };
        let mut response = Response::begin(expected, response, limit)?;
        response.websocket = socket;
        let findings = response.verify_headers(Verification {
            id,
            request: &exchange.request,
            request_headers: &exchange.headers,
            request_sent_at: exchange.sent_at,
            source: self.source,
            policy: &self.config.replay_policy,
            assertions: &self.assertions,
        })?;
        exchange.response = Some(response);
        Ok(findings)
    }

    pub(super) async fn part(&mut self, id: Uuid, part: u64, expected: &[u8]) -> Result<()> {
        let exchange = self
            .exchanges
            .get_mut(&id)
            .context("response part has no primary request")?;
        let response = exchange
            .response
            .as_mut()
            .context("response part preceded HTTP headers")?;
        if response.websocket.is_some() {
            // A VNC exchange can outlive the HTTP dispatch allowance. Each
            // scheduled message has a separate bounded progress deadline.
            return tokio::time::timeout(
                self.config.target_request_timeout,
                response.part(part, expected),
            )
            .await
            .context("Target WebSocket message timed out")?;
        }
        exchange
            .budget
            .wait(response.part(part, expected))
            .await
            .context("Target primary HTTP body did not arrive before its deadline")?
    }

    pub(super) async fn trailers(&mut self, id: Uuid, expected: Value) -> Result<()> {
        let exchange = self
            .exchanges
            .get_mut(&id)
            .context("response trailers have no primary request")?;
        let response = exchange
            .response
            .as_mut()
            .context("response trailers preceded HTTP headers")?;
        exchange
            .budget
            .wait(response.trailers(expected))
            .await
            .context("Target primary HTTP trailers did not arrive before their deadline")?
    }

    pub(super) async fn end(&mut self, id: Uuid) -> Result<ResponseValues> {
        let mut exchange = self
            .exchanges
            .remove(&id)
            .context("response end has no primary request")?;
        let mut response = exchange
            .response
            .take()
            .context("response end preceded HTTP headers")?;
        exchange
            .budget
            .wait(response.end())
            .await
            .context("Target primary HTTP response did not end before its deadline")??;
        response.verify(
            Verification {
                id,
                request: &exchange.request,
                request_headers: &exchange.headers,
                request_sent_at: exchange.sent_at,
                source: self.source,
                policy: &self.config.replay_policy,
                assertions: &self.assertions,
            },
            &mut self.references,
        )
    }

    pub(super) fn admits_disconnect(&self, id: Uuid) -> Result<()> {
        ensure!(
            self.exchanges.contains_key(&id),
            "driver disconnect has no primary request"
        );
        Ok(())
    }

    pub(super) async fn cancel(&mut self, id: Uuid, sequence: u64, reason: &str) -> Result<()> {
        self.exchanges
            .remove(&id)
            .context("cancellation has no primary request")?
            .cancel(sequence, reason, &mut self.detached_requests)
            .await
    }

    pub(super) fn is_empty(&self) -> bool {
        self.exchanges.is_empty()
    }

    pub(super) fn close_at_stop(&mut self) {
        self.exchanges.clear();
        self.detached_requests.abort_all();
    }
}

fn source_timestamp_header(request: &Value) -> Option<header::HeaderValue> {
    let timestamp: DateTime<Utc> = request["timestamp"].as_str()?.parse().ok()?;
    header::HeaderValue::from_str(&timestamp.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
        .ok()
}

pub(super) struct PreparedRequest {
    request: ReplayRequest<'static>,
    outbound: Request<Full<Bytes>>,
    headers: response::Headers,
    sent_at: DateTime<Utc>,
}

struct Exchange {
    request: ReplayRequest<'static>,
    headers: response::Headers,
    sent_at: DateTime<Utc>,
    budget: ResponseBudget,
    probe: bool,
    dispatch_before: Option<u64>,
    incoming: Option<JoinHandle<Result<Opened>>>,
    response: Option<Response>,
}

impl Exchange {
    async fn cancel(
        mut self,
        sequence: u64,
        reason: &str,
        detached_requests: &mut JoinSet<()>,
    ) -> Result<()> {
        match reason {
            "client_cancelled" | ENGINE_SHUTDOWN_CANCEL_REASON => Ok(()),
            "source_request_failed" => {
                let incoming = self
                    .incoming
                    .take()
                    .context("request failure followed response headers")?;
                if let Some(before) = self.dispatch_before
                    && sequence < before
                {
                    incoming.abort();
                    tracing::info!(
                        sequence,
                        before,
                        "cancelled primary request before dispatch"
                    );
                    return Ok(());
                }
                // Source can keep issuing dependencies after its gateway
                // loses the client-facing response. Let Target finish its
                // handler and discard the unrecorded response.
                let incoming = wait_task(incoming);
                while detached_requests.try_join_next().is_some() {}
                detached_requests.spawn(async move {
                    if let Ok(Ok(mut opened)) = incoming.await {
                        while let Some(Ok(_)) = opened.response.body_mut().frame().await {}
                    }
                });
                Ok(())
            }
            "source_response_reset" => {
                let response = self
                    .response
                    .as_mut()
                    .context("response reset has no observed HTTP headers")?;
                self.budget
                    .wait(response.expect_reset())
                    .await
                    .context("Target response remained pending instead of resetting")?
            }
            "source_response_timeout" => {
                let result = if let Some(response) = self.response.as_mut() {
                    tokio::time::timeout_at(self.budget.dispatch_deadline, response.end())
                        .await
                        .is_err()
                } else {
                    let incoming = self
                        .incoming
                        .take()
                        .context("missing pending HTTP request")?;
                    tokio::time::timeout_at(self.budget.dispatch_deadline, wait_task(incoming))
                        .await
                        .is_err()
                };
                ensure!(result, "Target response did not time out as recorded");
                Ok(())
            }
            _ => bail!("unsupported primary cancellation reason"),
        }
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        if let Some(task) = &self.incoming {
            task.abort();
        }
    }
}

struct Opened {
    response: http::Response<Incoming>,
    connection: Connection,
}

struct Connection(JoinHandle<()>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Only waits at this exchange's own Source events consume its response allowance.
/// Readiness and explicitly recorded timeouts have a wall deadline from dispatch.
struct ResponseBudget {
    dispatch_deadline: Instant,
    remaining: Option<Duration>,
}

impl ResponseBudget {
    fn new(timeout: Duration, probe: bool) -> Self {
        Self {
            dispatch_deadline: Instant::now() + timeout,
            remaining: (!probe).then_some(timeout),
        }
    }

    async fn wait<F: Future>(
        &mut self,
        event: F,
    ) -> Result<F::Output, tokio::time::error::Elapsed> {
        let Some(remaining) = &mut self.remaining else {
            return tokio::time::timeout_at(self.dispatch_deadline, event).await;
        };
        let start = Instant::now();
        let result = tokio::time::timeout_at(start + *remaining, event).await;
        *remaining = remaining.saturating_sub(start.elapsed());
        result
    }
}

async fn join(task: JoinHandle<Result<Opened>>, budget: &mut ResponseBudget) -> Result<Opened> {
    budget
        .wait(wait_task(task))
        .await
        .context("Target primary HTTP response headers timed out")??
}

fn wait_task(task: JoinHandle<Result<Opened>>) -> impl Future<Output = Result<Result<Opened>>> {
    struct Abort(tokio::task::AbortHandle);
    impl Drop for Abort {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let abort = Abort(task.abort_handle());
    async move {
        let _abort = abort;
        task.await
            .context("Target primary HTTP request task failed")
    }
}

async fn request_target(
    mut request: Request<Full<Bytes>>,
    deadline: Instant,
    probe: bool,
) -> Result<Opened> {
    let uri = request.uri();
    let host = uri
        .host()
        .context("Target primary HTTP URI has no host")?
        .to_owned();
    let port = uri.port_u16().unwrap_or(80);
    let host_header = uri
        .authority()
        .context("Target primary HTTP URI has no authority")?
        .as_str()
        .parse()?;
    let path = uri
        .path_and_query()
        .context("Target primary HTTP URI has no path")?
        .as_str()
        .parse()?;
    *request.uri_mut() = path;
    request.headers_mut().insert(header::HOST, host_header);
    let stream = loop {
        match TcpStream::connect((host.as_str(), port)).await {
            Ok(stream) => break stream,
            Err(error)
                if probe
                    && error.kind() == ErrorKind::ConnectionRefused
                    && Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(error) => return Err(error).context("Target primary HTTP connection failed"),
        }
    };
    stream.set_nodelay(true)?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
    let connection = Connection(tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    }));
    let response = sender
        .send_request(request)
        .await
        .context("Target primary HTTP request failed")?;
    Ok(Opened {
        response,
        connection,
    })
}
