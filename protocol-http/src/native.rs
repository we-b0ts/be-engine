//! Native HTTP sessions over the shared recording and Replay ports.
use crate::{
    message::{RequestMessage, ResponseMessage, StreamResponse},
    recorded,
};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use serde_json::Value;
use std::sync::Arc;
use traffic_model::{DependencyExchangeOutcome, recording::ProtocolRef};
use traffic_protocol::{
    connection::{
        CaptureSession, ConnectionInfo, Endpoint, NativeProtocol, RecordedExchange, ServerSession,
    },
    message::MessageEncoder,
};

mod evidence;
mod recording;
mod server;
mod terminal;
#[cfg(test)]
mod tests;
mod websocket;
mod websocket_refusal;
mod wire;

pub struct Native;

impl NativeProtocol for Native {
    fn decode_evidence(
        &self,
        event: &Value,
        payload: &[u8],
        side: traffic_protocol::evidence::MessageSide,
    ) -> Result<traffic_protocol::evidence::MessageEvidence> {
        evidence::decode(event, payload, side)
    }

    fn report_semantics(&self) -> &'static str {
        "http-native/v1"
    }
    fn recorded_exchange(&self, event: &Value) -> Result<Option<RecordedExchange>> {
        self.decode(event, None, false)
    }
    fn recorded_exchange_with_secrets(
        &self,
        event: &Value,
        secrets: &dyn traffic_protocol::evidence::EvidenceSecrets,
    ) -> Result<Option<RecordedExchange>> {
        self.decode(event, Some(secrets), false)
    }
    fn recorded_session_exchange(
        &self,
        event: &Value,
        secrets: &dyn traffic_protocol::evidence::EvidenceSecrets,
    ) -> Result<Option<RecordedExchange>> {
        self.decode(event, Some(secrets), true)
    }
    fn recorded_protocol(&self, event: &Value) -> Result<Option<traffic_protocol::ProtocolId>> {
        if event["event_type"] != "http_exchange" {
            return Ok(None);
        }
        let scheme = recorded::HttpScheme::from_recorded(
            event["scheme"].as_str().context("HTTP scheme missing")?,
        )?;
        Ok(Some(traffic_protocol::ProtocolId::new(match scheme {
            recorded::HttpScheme::Http => "http",
            recorded::HttpScheme::Https => "https",
        })))
    }
    fn recorded_endpoint(&self, event: &Value) -> Result<Option<Endpoint>> {
        if event["event_type"] != "http_exchange" {
            return Ok(None);
        }
        let record: recorded::RecordedExchange = serde_json::from_value(event.clone())?;
        Ok(Some(record.identity()?.1))
    }
    fn server_session(&self, _info: ConnectionInfo) -> Result<Box<dyn ServerSession>> {
        Ok(Box::new(server::Server))
    }
    fn capture_session(&self, info: ConnectionInfo) -> Result<Box<dyn CaptureSession>> {
        Ok(Box::new(recording::Capture(info)))
    }
}

fn finite_response_headers(headers: &crate::headers::HeaderSnapshot) -> Result<()> {
    ensure!(
        !event_stream_headers(headers),
        "HTTP event streams require an installed streaming capture capability"
    );
    Ok(())
}

fn event_stream_headers(headers: &crate::headers::HeaderSnapshot) -> bool {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .flat_map(|(_, values)| values)
        .any(|value| {
            matches!(
                value
                    .split(';')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase()
                    .as_str(),
                "text/event-stream" | "application/x-ndjson" | "application/ndjson"
            )
        })
}

impl Native {
    fn decode(
        &self,
        event: &Value,
        secrets: Option<&dyn traffic_protocol::evidence::EvidenceSecrets>,
        event_session: bool,
    ) -> Result<Option<RecordedExchange>> {
        if event["event_type"] != "http_exchange" {
            return Ok(None);
        }
        let mut record: recorded::RecordedExchange = serde_json::from_value(event.clone())?;
        if event_session && record.observation.is_none() {
            let sequence = record
                .capture
                .as_ref()
                .map_or_else(|| "unknown".into(), |capture| capture.sequence.to_string());
            anyhow::bail!(
                "Source seq {sequence}: recorded HTTP dependency {} {} is missing Case ID metadata",
                record.method,
                crate::observation::request_path(&record.uri)
            );
        }
        if let Some(secrets) = secrets {
            for (name, values) in &mut record.request_headers {
                for value in values {
                    *value = secrets
                        .unseal_text(&name.to_ascii_lowercase(), value)?
                        .into_owned();
                }
            }
        }
        ensure!(
            record
                .request_headers
                .values()
                .flatten()
                .all(|value| { !value.starts_with("traffic-e2e:enc:") && value != "<redacted>" }),
            "protected HTTP headers require an installed Source decryption capability"
        );
        let (_, endpoint) = record.identity()?;
        let reference = ProtocolRef::exchange(
            "http",
            record
                .id
                .as_deref()
                .context("HTTP exchange identity missing")?
                .parse()?,
        );
        let uri: hyper::Uri = record.uri.parse()?;
        let boundary = if record.outcome.is_client_terminated() && record.response_headers.is_none()
        {
            record.validate_termination(false)?;
            Some(traffic_protocol::output::OutputBoundary::ClientTermination)
        } else if record.response_headers.is_none()
            && record.outcome.termination().is_some_and(|end| {
                end.side == traffic_model::TerminationSide::Server
                    && end.kind == traffic_model::TerminationKind::Eof
                    && end.scope == traffic_model::TerminationScope::WriteHalf
            })
        {
            record.validate_termination(false)?;
            Some(traffic_protocol::output::OutputBoundary::ServerEof)
        } else if record.outcome == DependencyExchangeOutcome::NoResponse {
            Some(traffic_protocol::output::OutputBoundary::TargetStop)
        } else {
            None
        };
        let request = RequestMessage {
            method: record.method.to_ascii_uppercase(),
            uri: uri
                .path_and_query()
                .map_or("/", |path| path.as_str())
                .to_owned(),
            headers: record.request_headers,
            body: recorded::decode_body(&record.request_body)?.into(),
            observation: record.observation,
        };
        if let Some(boundary) = boundary {
            ensure!(
                event_session
                    && record.error.is_none()
                    && record.response_status.is_none()
                    && record.response_headers.is_none()
                    && record.response_body.is_none()
                    && record.response_stream.is_none(),
                "HTTP termination before a response requires managed Session evidence"
            );
            return Ok(Some(RecordedExchange {
                reference,
                endpoint,
                lane: None,
                response_delay: std::time::Duration::ZERO,
                input: traffic_protocol::connection::RecordedInput::Request(Arc::new(request)),
                response: Arc::new(terminal::TerminalResponse(boundary)),
            }));
        }
        let response_headers = record
            .response_headers
            .take()
            .context("HTTP response headers missing")?;
        ensure!(
            !event_stream_headers(&response_headers) || record.response_stream.is_some(),
            "HTTP event stream is missing recorded stream evidence"
        );
        let client_terminated = event_session
            && record.outcome.termination().is_some_and(|end| {
                end.side == traffic_model::TerminationSide::Client
                    && matches!(
                        (end.kind, end.scope),
                        (
                            traffic_model::TerminationKind::Cancelled,
                            traffic_model::TerminationScope::Stream
                        ) | (
                            traffic_model::TerminationKind::Reset,
                            traffic_model::TerminationScope::Connection
                        )
                    )
            });
        ensure!(
            (record.outcome == DependencyExchangeOutcome::Response || client_terminated)
                && record.error.is_none(),
            "HTTP Replay requires a complete response"
        );
        let duration_ms = record.duration_ms.as_ref().and_then(Value::as_u64);
        let response_delay_ms = if let Some(stream) = record
            .response_stream
            .as_ref()
            .filter(|stream| stream.stopped_at_source_exit || client_terminated)
        {
            ensure!(
                event_session,
                "HTTP terminated response prefix requires managed Session Replay"
            );
            ensure!(
                duration_ms == Some(stream.end_ms),
                "HTTP terminated response duration differs from its captured prefix"
            );
            stream.headers_ms
        } else {
            ensure!(
                !client_terminated,
                "HTTP client termination requires stream evidence"
            );
            duration_ms.unwrap_or_default()
        };
        let status = record
            .response_status
            .context("HTTP response status missing")?;
        ensure!(
            status != 101 || (event_session && !client_terminated),
            "HTTP upgrades require an installed streaming capability"
        );
        let body = recorded::decode_body(
            record
                .response_body
                .as_ref()
                .context("HTTP response body missing")?,
        )?;
        let response = ResponseMessage {
            status,
            headers: response_headers,
            body: body.into(),
            head_request: request.method == "HEAD",
        };
        let upgrade_key = if status == 101 {
            Some(websocket_refusal::offer_key(&request).context("invalid WebSocket request")?)
        } else {
            None
        };
        let request = websocket_refusal::recorded_request(
            request,
            status,
            &response.headers,
            record.response_stream.is_some(),
        );
        let (response, response_delay_ms): (Arc<dyn MessageEncoder>, _) =
            match (upgrade_key, record.response_stream) {
                (Some(key), stream) => {
                    let stream = stream.context("missing WebSocket stream evidence")?;
                    let delay = stream.headers_ms;
                    (
                        Arc::new(websocket::Response::new(&key, response, stream)?),
                        delay,
                    )
                }
                (None, Some(stream)) => (
                    Arc::new(StreamResponse::new(response, stream, client_terminated)?),
                    response_delay_ms,
                ),
                (None, None) => (Arc::new(response), response_delay_ms),
            };
        Ok(Some(RecordedExchange {
            reference,
            endpoint,
            lane: None,
            response_delay: std::time::Duration::from_millis(response_delay_ms),
            input: traffic_protocol::connection::RecordedInput::Request(request),
            response,
        }))
    }
}
