use std::convert::Infallible;
use std::time::Instant;

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use chrono::Utc;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::header::HOST;
use hyper::http::uri::{Authority, PathAndQuery, Scheme};
use hyper::service::service_fn;
use hyper::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::AppState;
use crate::access_policy::AccessDecision;
use crate::active_case::DependencyTargets;
use crate::http::access::classify_method;
use crate::http::forward::{HostHeaderPolicy, append_end_to_end_headers};
use crate::http::rewrite::{self, RewriteInput};
use crate::http::termination::{ClientTermination, ObservedClientIo};
use crate::protocols::recording::events::{
    HttpExchangeEvent, ProxyErrorEvent, RecorderEvent, redact_headers,
};
use crate::protocols::recording::http::dependency::PendingHttpCapture;
use crate::recorder::connections::DependencyIo;
use crate::recording_control::RecordingListener;

type ProxyBody = BoxBody<Bytes, std::io::Error>;

#[derive(Clone)]
struct ConnectionOwnership {
    termination: ClientTermination,
    _registration: std::sync::Arc<crate::recorder::connections::DependencyConnectionGuard>,
}

impl ConnectionOwnership {
    async fn finish(self, result: Result<()>) -> Result<()> {
        if self.termination.server_write_half_closed() {
            self.termination
                .retain_read_half()
                .await
                .context("failed to retain HTTP client read half")
        } else {
            result.context("HTTP proxy transport ended with an error")
        }
    }
}

use crate::protocols::recording::http::{stream, websocket};
mod network;
#[cfg(test)]
mod stream_tests;

#[cfg(test)]
mod timeout_tests;

pub async fn run(state: AppState) -> Result<()> {
    let listener = TcpListener::bind(state.config().http.listen)
        .await
        .with_context(|| format!("failed to bind HTTP proxy {}", state.config().http.listen))?;
    run_with_listener(state, listener).await
}

// Keep ownership of ephemeral listeners through startup in concurrent tests.
pub async fn run_with_listener(state: AppState, listener: TcpListener) -> Result<()> {
    state.mark_recording_listener_ready(RecordingListener::HttpProxy);
    info!(listen = %state.config().http.listen, "HTTP/HTTPS proxy listening");

    loop {
        let (stream, peer_addr) = listener
            .accept()
            .await
            .context("failed to accept HTTP client")?;
        stream
            .set_nodelay(true)
            .context("failed to enable TCP_NODELAY for HTTP proxy client")?;
        let termination = ClientTermination::with_control(&stream)?;
        let stream = DependencyIo::new_observed(
            stream,
            state.dependency_connections(),
            "http_proxy",
            termination.connection_observation(),
        )?;
        let ownership = ConnectionOwnership {
            termination,
            _registration: stream.registration(),
        };
        let state = state.clone();
        let mut protocol_session =
            match crate::protocols::http_session(state.dependency_providers()) {
                Ok(session) => session,
                Err(error) => {
                    warn!(%error, "failed to create HTTP protocol session");
                    continue;
                }
            };
        tokio::spawn(async move {
            let io = TokioIo::new(ObservedClientIo::new(stream, ownership.termination.clone()));
            let service_ownership = ownership.clone();
            let client_addr = Some(peer_addr.to_string());
            let service = service_fn(move |req| {
                let state = state.clone();
                let client_addr = client_addr.clone();
                let ownership = service_ownership.clone();
                async move {
                    Ok::<_, Infallible>(
                        handle_proxy_request(req, state, client_addr, ownership).await,
                    )
                }
            });

            let result = ownership
                .termination
                .serve(
                    protocol_session
                        .connection(io.into_inner(), service, true)
                        .with_upgrades(),
                )
                .await;
            if let Err(err) = ownership.finish(result).await {
                warn!(error = %err, "HTTP proxy connection ended with error");
            }
        });
    }
}

async fn handle_proxy_request(
    req: Request<Incoming>,
    state: AppState,
    client_addr: Option<String>,
    ownership: ConnectionOwnership,
) -> Response<ProxyBody> {
    if req.method() == Method::CONNECT {
        return handle_connect(req, state, client_addr, ownership).await;
    }

    forward_and_record(req, state, client_addr, "http", None, ownership.termination).await
}

async fn handle_connect(
    req: Request<Incoming>,
    state: AppState,
    client_addr: Option<String>,
    ownership: ConnectionOwnership,
) -> Response<ProxyBody> {
    let authority = match connect_authority(req.uri()) {
        Some(authority) => authority,
        None => {
            return simple_response(StatusCode::BAD_REQUEST, "CONNECT request missing authority");
        }
    };

    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                let target = authority.clone();
                if let Err(err) = serve_mitm_connection(
                    upgraded,
                    authority,
                    state.clone(),
                    client_addr.clone(),
                    ownership,
                )
                .await
                {
                    error!(error = %err, "HTTPS MITM connection failed");
                    let _ = state
                        .recorder()
                        .record(RecorderEvent::ProxyError(ProxyErrorEvent {
                            id: Uuid::new_v4(),
                            connection_id: None,
                            timestamp: Utc::now(),
                            protocol: "https".to_string(),
                            client_addr,
                            target: Some(target),
                            error: err.to_string(),
                        }))
                        .await;
                }
            }
            Err(err) => {
                error!(error = %err, "failed to upgrade CONNECT tunnel");
            }
        }
    });

    simple_response(StatusCode::OK, "")
}

async fn serve_mitm_connection(
    upgraded: hyper::upgrade::Upgraded,
    authority: String,
    state: AppState,
    client_addr: Option<String>,
    ownership: ConnectionOwnership,
) -> Result<()> {
    let host = authority_host(&authority);
    let server_config = state.ca().server_config_for_host(&host)?;
    let acceptor = TlsAcceptor::from(server_config);
    let tls = acceptor
        .accept(TokioIo::new(upgraded))
        .await
        .with_context(|| format!("failed TLS handshake with client for {authority}"))?;

    let termination = ownership.termination.clone();
    let mut protocol_session = crate::protocols::http_session(state.dependency_providers())?;
    let io = TokioIo::new(ObservedClientIo::new(tls, termination.clone()));
    let service = service_fn(move |req| {
        let state = state.clone();
        let client_addr = client_addr.clone();
        let authority = authority.clone();
        let termination = termination.clone();
        async move {
            Ok::<_, Infallible>(
                forward_and_record(
                    req,
                    state,
                    client_addr,
                    "https",
                    Some(authority),
                    termination,
                )
                .await,
            )
        }
    });

    let result = ownership
        .termination
        .serve(
            protocol_session
                .connection(io.into_inner(), service, true)
                .with_upgrades(),
        )
        .await;
    ownership.finish(result).await
}

async fn forward_and_record(
    mut req: Request<Incoming>,
    state: AppState,
    client_addr: Option<String>,
    scheme: &str,
    fallback_authority: Option<String>,
    termination: ClientTermination,
) -> Response<ProxyBody> {
    let started = Instant::now();
    let request_started_at = Utc::now();
    let method = req.method().clone();
    let original_uri = req.uri().clone();
    let operation_class = classify_method(&method);
    if state.access_decision(operation_class) == AccessDecision::Reject {
        state
            .record_readonly_rejection(
                scheme,
                operation_class,
                method.to_string(),
                client_addr,
                Some(original_uri.to_string()),
                "HTTP method is classified as a write operation",
            )
            .await;
        return simple_response(
            StatusCode::FORBIDDEN,
            "request blocked by recording access policy",
        );
    }
    let mut request_headers = req.headers().clone();
    let authority = original_uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| fallback_authority.clone())
        .or_else(|| {
            request_headers
                .get(HOST)
                .and_then(|value| value.to_str().ok())
                .map(ToOwned::to_owned)
        });
    let targets = match state.admit_http_dependency(
        &method,
        &original_uri,
        authority.as_deref(),
        &mut request_headers,
    ) {
        Ok(targets) => targets,
        Err(error) => return simple_response(StatusCode::BAD_REQUEST, &error.to_string()),
    };
    let request_headers_for_record =
        match state.recorder().capture_request_headers(&request_headers) {
            Ok(headers) => headers,
            Err(error) => {
                warn!(error = %error, "failed to protect recorded proxy request headers");
                return simple_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to protect recorded request headers",
                );
            }
        };

    let id = targets
        .capture
        .as_ref()
        .map_or_else(Uuid::new_v4, |capture| capture.exchange_id());

    let upgrade = websocket::offer(&state, &mut req);
    let request_body = match req.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(err) => {
            return record_http_error(HttpErrorContext {
                targets: targets.clone(),
                state,
                id,
                client_addr,
                scheme: scheme.to_string(),
                method,
                original_uri,
                authority,
                request_headers: request_headers_for_record,
                request_body: Bytes::new(),
                started,
                request_started_at,
                err: anyhow!("failed to read request body: {err}"),
            })
            .await;
        }
    };

    let outbound_uri = match make_upstream_uri(&original_uri, scheme, authority.as_deref()) {
        Ok(uri) => uri,
        Err(err) => {
            return record_http_error(HttpErrorContext {
                targets: targets.clone(),
                state,
                id,
                client_addr,
                scheme: scheme.to_string(),
                method,
                original_uri,
                authority,
                request_headers: request_headers_for_record,
                request_body,
                started,
                request_started_at,
                err,
            })
            .await;
        }
    };

    let mut outbound = match build_upstream_request(
        &method,
        outbound_uri,
        request_body.clone(),
        &request_headers,
    ) {
        Ok(req) => req,
        Err(err) => {
            return record_http_error(HttpErrorContext {
                targets: targets.clone(),
                state,
                id,
                client_addr,
                scheme: scheme.to_string(),
                method,
                original_uri,
                authority,
                request_headers: request_headers_for_record,
                request_body,
                started,
                request_started_at,
                err,
            })
            .await;
        }
    };

    if let Err(err) = network::observe_request_attempt(&state, outbound.uri()).await {
        return record_http_error(HttpErrorContext {
            targets: targets.clone(),
            state,
            id,
            client_addr,
            scheme: scheme.to_string(),
            method,
            original_uri,
            authority,
            request_headers: request_headers_for_record,
            request_body,
            started,
            request_started_at,
            err,
        })
        .await;
    }

    let mut capture_event = HttpExchangeEvent {
        observation: None,
        outcome: crate::DependencyExchangeOutcome::Response,
        id,
        timestamp: Utc::now(),
        request_started_at,
        client_addr: client_addr.clone(),
        upstream_addr: None,
        scheme: scheme.to_string(),
        method: method.to_string(),
        uri: original_uri.to_string(),
        authority: authority.clone(),
        request_headers: request_headers_for_record.clone(),
        request_body: request_body.clone().into(),
        response_status: None,
        response_headers: None,
        response_body: None,
        response_stream: None,
        discovered_tcp_targets: Vec::new(),
        duration_ms: 0,
        error: None,
    };
    if upgrade.is_some() {
        traffic_protocol_http::session_websocket::set_upgrade(outbound.headers_mut());
    }
    let pending = PendingHttpCapture::new(
        state.clone(),
        targets.clone(),
        capture_event.clone(),
        started,
        termination.clone(),
    );
    let capture_context = pending.context();
    pending
        .run(async {
            match crate::http::client::send_observed(state.client(), outbound, started).await {
                Ok(upstream_response) => {
                    capture_event.upstream_addr =
                        crate::http::client::upstream_addr(&upstream_response);
                    if upstream_response.status() == StatusCode::SWITCHING_PROTOCOLS {
                        return websocket::response(upstream_response, upgrade, capture_context);
                    }
                    if stream::is_stream(
                        &method,
                        upstream_response.status(),
                        upstream_response.headers(),
                    ) {
                        return stream::response(
                            upstream_response,
                            stream::CaptureContext {
                                state,
                                targets: targets.clone(),
                                event: capture_event,
                                started,
                                termination,
                            },
                        );
                    }
                    let status = upstream_response.status();
                    let mut response_headers = upstream_response.headers().clone();
                    let mut body_bytes = match capture_context
                        .collect_response_body(upstream_response.into_body())
                        .await
                    {
                        Ok(bytes) => bytes,
                        Err(err) => {
                            return record_http_error(HttpErrorContext {
                                targets: targets.clone(),
                                state,
                                id,
                                client_addr,
                                scheme: scheme.to_string(),
                                method,
                                original_uri,
                                authority,
                                request_headers: request_headers_for_record,
                                request_body,
                                started,
                                request_started_at,
                                err: anyhow!("failed to read upstream response body: {err}"),
                            })
                            .await;
                        }
                    };
                    let mut discovered_tcp_targets = Vec::new();
                    match rewrite::apply(
                        state.response_rewrites(),
                        state.dns_registry(),
                        state.kubectl_proxy_manager(),
                        state.ca().ca_cert_pem_ref(),
                        state.config().recording.decoded_body_limit(),
                        RewriteInput {
                            method: &method,
                            uri: &original_uri,
                            authority: authority.as_deref(),
                            status,
                            headers: &response_headers,
                            body: &body_bytes,
                        },
                    )
                    .await
                    {
                        Ok(Some(rewritten)) => {
                            targets.transformed(rewritten.transformation);
                            response_headers = rewritten.headers;
                            body_bytes = rewritten.body;
                            discovered_tcp_targets = rewritten.discovered_tcp_targets;
                        }
                        Ok(None) => {}
                        Err(err) => {
                            return record_http_error(HttpErrorContext {
                                targets: targets.clone(),
                                state,
                                id,
                                client_addr,
                                scheme: scheme.to_string(),
                                method,
                                original_uri,
                                authority,
                                request_headers: request_headers_for_record,
                                request_body,
                                started,
                                request_started_at,
                                err,
                            })
                            .await;
                        }
                    }
                    let response_headers_for_record =
                        redact_headers(&response_headers, &state.config().recording.redact_headers);

                    let event = HttpExchangeEvent {
                        observation: None,
                        outcome: crate::DependencyExchangeOutcome::Response,
                        id,
                        timestamp: Utc::now(),
                        request_started_at,
                        client_addr,
                        upstream_addr: capture_event.upstream_addr,
                        scheme: scheme.to_string(),
                        method: method.to_string(),
                        uri: original_uri.to_string(),
                        authority,
                        request_headers: request_headers_for_record,
                        request_body: capture_event.request_body,
                        response_status: Some(status.as_u16()),
                        response_headers: Some(response_headers_for_record),
                        response_body: Some(body_bytes.clone().into()),
                        response_stream: None,
                        discovered_tcp_targets,
                        duration_ms: started.elapsed().as_millis(),
                        error: None,
                    };
                    capture_context.record_buffered_response(event);
                    build_downstream_response(status, &response_headers, body_bytes)
                }
                Err(err) => {
                    if let Some(observed) = err.termination
                        && capture_context.forward_server_termination(observed)
                    {
                        return crate::protocols::recording::http::dependency::closed_response();
                    }
                    record_http_error(HttpErrorContext {
                        targets: targets.clone(),
                        state,
                        id,
                        client_addr,
                        scheme: scheme.to_string(),
                        method,
                        original_uri,
                        authority,
                        request_headers: request_headers_for_record,
                        request_body,
                        started,
                        request_started_at,
                        err: anyhow!("upstream request failed: {err}"),
                    })
                    .await
                }
            }
        })
        .await
}

struct HttpErrorContext {
    targets: DependencyTargets,
    state: AppState,
    id: Uuid,
    client_addr: Option<String>,
    scheme: String,
    method: Method,
    original_uri: Uri,
    authority: Option<String>,
    request_headers: crate::protocols::recording::events::HeaderMapSnapshot,
    request_body: Bytes,
    started: Instant,
    request_started_at: chrono::DateTime<Utc>,
    err: anyhow::Error,
}

async fn record_http_error(ctx: HttpErrorContext) -> Response<ProxyBody> {
    let error = format!("{:#}", ctx.err);
    let event = HttpExchangeEvent {
        observation: None,
        outcome: crate::DependencyExchangeOutcome::Response,
        id: ctx.id,
        timestamp: Utc::now(),
        request_started_at: ctx.request_started_at,
        client_addr: ctx.client_addr.clone(),
        upstream_addr: None,
        scheme: ctx.scheme.clone(),
        method: ctx.method.to_string(),
        uri: ctx.original_uri.to_string(),
        authority: ctx.authority.clone(),
        request_headers: ctx.request_headers,
        request_body: ctx.request_body.into(),
        response_status: None,
        response_headers: None,
        response_body: None,
        response_stream: None,
        discovered_tcp_targets: Vec::new(),
        duration_ms: ctx.started.elapsed().as_millis(),
        error: Some(error.clone()),
    };
    ctx.state
        .record_event_for_targets(RecorderEvent::HttpExchange(event), ctx.targets.clone());
    record_event_and_case_dependency(
        &ctx.state,
        RecorderEvent::ProxyError(ProxyErrorEvent {
            id: Uuid::new_v4(),
            connection_id: None,
            timestamp: Utc::now(),
            protocol: ctx.scheme,
            client_addr: ctx.client_addr,
            target: ctx.authority,
            error: error.clone(),
        }),
    );
    simple_response(StatusCode::BAD_GATEWAY, &error)
}

fn record_event_and_case_dependency(state: &AppState, event: RecorderEvent) {
    state.record_event(event);
}

fn build_upstream_request(
    method: &Method,
    uri: Uri,
    body: Bytes,
    source_headers: &HeaderMap,
) -> Result<Request<Full<Bytes>>> {
    let mut builder = Request::builder().method(method).uri(uri);
    let headers = builder.headers_mut().expect("request builder headers");
    append_end_to_end_headers(source_headers, headers, HostHeaderPolicy::Preserve);
    builder
        .body(Full::new(body))
        .context("failed to build upstream request")
}

fn build_downstream_response(
    status: StatusCode,
    headers: &hyper::HeaderMap,
    body: Bytes,
) -> Response<ProxyBody> {
    let mut builder = Response::builder().status(status);
    let out_headers = builder.headers_mut().expect("response builder headers");
    append_end_to_end_headers(headers, out_headers, HostHeaderPolicy::Preserve);
    builder
        .body(boxed_body(body))
        .unwrap_or_else(|_| simple_response(StatusCode::BAD_GATEWAY, "failed to build response"))
}

fn simple_response(status: StatusCode, body: &str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .body(boxed_body(Bytes::copy_from_slice(body.as_bytes())))
        .expect("valid static response")
}

fn boxed_body(bytes: Bytes) -> ProxyBody {
    Full::new(bytes)
        .map_err(|never: Infallible| match never {})
        .boxed()
}

fn make_upstream_uri(uri: &Uri, scheme: &str, authority: Option<&str>) -> Result<Uri> {
    if uri.scheme().is_some() && uri.authority().is_some() {
        return Ok(uri.clone());
    }

    let scheme = Scheme::try_from(scheme).context("invalid upstream scheme")?;
    let authority = authority.ok_or_else(|| anyhow!("request missing authority/host"))?;
    let authority = Authority::try_from(authority).context("invalid upstream authority")?;
    let path_and_query = uri
        .path_and_query()
        .cloned()
        .unwrap_or_else(|| PathAndQuery::from_static("/"));

    let mut parts = hyper::http::uri::Parts::default();
    parts.scheme = Some(scheme);
    parts.authority = Some(authority);
    parts.path_and_query = Some(path_and_query);
    Uri::from_parts(parts).context("failed to construct upstream URI")
}

fn connect_authority(uri: &Uri) -> Option<String> {
    uri.authority().map(ToString::to_string).or_else(|| {
        let path = uri.path();
        (!path.is_empty()).then(|| path.to_string())
    })
}

fn authority_host(authority: &str) -> String {
    if let Some(stripped) = authority
        .strip_prefix('[')
        .and_then(|value| value.split_once(']').map(|parts| parts.0))
    {
        return stripped.to_string();
    }
    authority.split(':').next().unwrap_or(authority).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_absolute_uri_from_origin_form() {
        let uri = "/hello?x=1".parse::<Uri>().unwrap();
        let upstream = make_upstream_uri(&uri, "https", Some("example.com:443")).unwrap();
        assert_eq!(upstream.to_string(), "https://example.com:443/hello?x=1");
    }
}
