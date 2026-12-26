//! HTTP observations and content verification for one exchange.

use std::{collections::BTreeMap, path::Path};

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::{Buf as _, BytesMut};
use chrono::{DateTime, Utc};
use http_body_util::BodyExt;
use hyper::{
    HeaderMap,
    body::{Body, Incoming},
    header,
};
use serde_json::{Value, json};
use traffic_session_findings::Finding;
use uuid::Uuid;

use crate::primary_protocol::assertion::{ResponseAssertionOptions, ResponseAssertionRuntime};

use super::references::ResponseReferences;
use super::{Connection, Opened, ResponseValues};

pub(super) type Headers = BTreeMap<String, Vec<String>>;

pub(super) struct Response {
    expected: Value,
    pub(super) websocket: Option<Box<super::websocket::ReplaySocket>>,
    checked_headers: Option<ResponseValues>,
    source_headers: Headers,
    source_body: Vec<u8>,
    target_headers: Headers,
    target_status: u16,
    target_headers_at: DateTime<Utc>,
    actual_body: BytesMut,
    incoming: Option<Incoming>,
    reader: Option<BodyReader>,
    pending_trailers: Option<HeaderMap>,
    _connection: Connection,
    streaming: bool,
    sse: bool,
    limit: usize,
    seen_target_bytes: usize,
    seen_source_bytes: usize,
    last_part: Option<u64>,
}

type BufferedBody = (Incoming, BytesMut, Option<HeaderMap>);
struct BodyReader(tokio::task::JoinHandle<Result<BufferedBody>>);

impl Drop for BodyReader {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Response {
    pub(super) fn begin(expected: Value, opened: Opened, limit: usize) -> Result<Self> {
        let (parts, incoming) = opened.response.into_parts();
        let source_headers: Headers = serde_json::from_value(expected["headers"].clone())
            .context("recorded primary response headers are unavailable")?;
        let mut media_types = source_headers
            .get(header::CONTENT_TYPE.as_str())
            .into_iter()
            .flatten()
            .map(|value| value.split(';').next().unwrap_or_default().trim());
        let sse = media_types
            .clone()
            .any(|value| value.eq_ignore_ascii_case("text/event-stream"));
        let streaming = sse
            || media_types.any(|value| {
                value.eq_ignore_ascii_case("application/x-ndjson")
                    || value.eq_ignore_ascii_case("application/ndjson")
            });
        Ok(Self {
            expected,
            checked_headers: None,
            websocket: None,
            source_headers,
            source_body: Vec::new(),
            target_headers: snapshot_headers(&parts.headers),
            target_status: parts.status.as_u16(),
            incoming: Some(incoming),
            reader: None,
            pending_trailers: None,
            _connection: opened.connection,
            target_headers_at: Utc::now(),
            actual_body: BytesMut::new(),
            streaming,
            sse,
            limit,
            seen_target_bytes: 0,
            seen_source_bytes: 0,
            last_part: None,
        })
    }

    pub(super) async fn part(&mut self, part: u64, expected: &[u8]) -> Result<()> {
        ensure!(
            self.last_part
                .map_or(part <= 1, |previous| previous.checked_add(1) == Some(part)),
            "invalid primary HTTP body part order"
        );
        self.last_part = Some(part);
        if let Some(socket) = &mut self.websocket {
            return socket.part(part, expected).await;
        }
        self.seen_source_bytes = self.seen_source_bytes.saturating_add(expected.len());
        ensure!(
            self.seen_source_bytes <= self.limit,
            "recorded primary HTTP body exceeds the response budget"
        );
        if self.streaming {
            while self.actual_body.len() < expected.len() {
                ensure!(
                    self.data().await?,
                    "Target primary stream ended before a recorded body part"
                );
            }
            let actual = &self.actual_body[..expected.len()];
            ensure!(
                actual == expected
                    || self.sse && sse_timestamp_ping(expected) && sse_timestamp_ping(actual),
                "Target primary stream body differs at recorded part {part}"
            );
            self.actual_body.advance(expected.len());
        } else {
            if !expected.is_empty() && self.seen_target_bytes == 0 {
                ensure!(
                    self.data().await?,
                    "Target primary response ended before a recorded body part"
                );
            }
            // A proxy may need to forward the entire upstream response before
            // its delivery receipt. Waiting for the primary end can deadlock
            // both sockets. Read ahead without advancing any session event.
            if self.seen_target_bytes > 0
                && self
                    .incoming
                    .as_ref()
                    .is_some_and(|body| !body.is_end_stream())
            {
                let mut body = self.incoming.take().context("missing primary body")?;
                let mut bytes = std::mem::take(&mut self.actual_body);
                let limit = self.limit;
                self.reader = Some(BodyReader(tokio::spawn(async move {
                    while let Some(frame) = body
                        .frame()
                        .await
                        .transpose()
                        .context("Target primary HTTP receive failed")?
                    {
                        match frame.into_data() {
                            Ok(data) => {
                                ensure!(
                                    bytes.len().saturating_add(data.len()) <= limit,
                                    "Target primary HTTP body exceeds the response budget"
                                );
                                bytes.extend_from_slice(&data);
                            }
                            Err(frame) => {
                                let trailers = frame
                                    .into_trailers()
                                    .ok()
                                    .context("unsupported Target HTTP frame")?;
                                return Ok((body, bytes, Some(trailers)));
                            }
                        }
                    }
                    Ok((body, bytes, None))
                })));
            }
            self.source_body.extend_from_slice(expected);
        }
        Ok(())
    }

    async fn finish_reader(&mut self) -> Result<()> {
        if let Some(mut reader) = self.reader.take() {
            let (body, bytes, trailers) = (&mut reader.0).await??;
            self.incoming = Some(body);
            self.seen_target_bytes = bytes.len();
            self.actual_body = bytes;
            self.pending_trailers = trailers;
        }
        Ok(())
    }

    async fn data(&mut self) -> Result<bool> {
        let Some(frame) = self
            .incoming
            .as_mut()
            .context("missing primary body")?
            .frame()
            .await
            .transpose()
            .context("Target primary HTTP receive failed")?
        else {
            return Ok(false);
        };
        let data = frame
            .into_data()
            .ok()
            .context("Target sent HTTP trailers where data was expected")?;
        self.seen_target_bytes = self.seen_target_bytes.saturating_add(data.len());
        ensure!(
            self.seen_target_bytes <= self.limit,
            "Target primary HTTP body exceeds the response budget"
        );
        self.actual_body.extend_from_slice(&data);
        Ok(true)
    }

    pub(super) async fn trailers(&mut self, expected: Value) -> Result<()> {
        let expected: Headers =
            serde_json::from_value(expected).context("invalid recorded HTTP trailers")?;
        self.finish_reader().await?;
        let actual = loop {
            if let Some(trailers) = self.pending_trailers.take() {
                break trailers;
            }
            let frame = self
                .incoming
                .as_mut()
                .context("missing primary body")?
                .frame()
                .await
                .transpose()?
                .context("Target did not send recorded HTTP trailers")?;
            match frame.into_trailers() {
                Ok(trailers) => break trailers,
                Err(frame) => {
                    let data = frame
                        .into_data()
                        .ok()
                        .context("unsupported Target HTTP frame")?;
                    ensure!(
                        !self.streaming || data.is_empty(),
                        "Target sent extra HTTP stream data before trailers"
                    );
                    self.seen_target_bytes = self.seen_target_bytes.saturating_add(data.len());
                    ensure!(
                        self.seen_target_bytes <= self.limit,
                        "Target primary HTTP body exceeds the response budget"
                    );
                    self.actual_body.extend_from_slice(&data);
                }
            }
        };
        ensure!(
            snapshot_headers(&actual) == expected,
            "Target primary HTTP trailers differ"
        );
        Ok(())
    }

    pub(super) async fn end(&mut self) -> Result<()> {
        if let Some(socket) = &self.websocket {
            return socket.end();
        }
        self.finish_reader().await?;
        ensure!(
            self.pending_trailers.is_none(),
            "Target sent HTTP trailers where data was expected"
        );
        while self.data().await? {
            ensure!(
                !self.streaming || self.actual_body.is_empty(),
                "Target sent extra primary stream data"
            );
        }
        ensure!(
            !self.streaming || self.actual_body.is_empty(),
            "Target sent extra primary stream data"
        );
        Ok(())
    }

    pub(super) async fn expect_reset(&mut self) -> Result<()> {
        if let Some(socket) = &mut self.websocket {
            return socket.expect_reset().await;
        }
        ensure!(
            self.actual_body.is_empty(),
            "Target sent extra body data before the recorded reset"
        );
        ensure!(
            matches!(
                self.incoming
                    .as_mut()
                    .context("missing primary body")?
                    .frame()
                    .await,
                Some(Err(_))
            ),
            "Target did not reset the primary response as recorded"
        );
        Ok(())
    }

    pub(super) fn verify_headers(
        &mut self,
        verification: Verification<'_>,
    ) -> Result<Vec<Finding>> {
        let mut checked = self.assert(verification, true)?;
        let findings = std::mem::take(&mut checked.findings);
        self.checked_headers = Some(checked);
        Ok(findings)
    }

    pub(super) fn verify(
        mut self,
        verification: Verification<'_>,
        references: &mut ResponseReferences,
    ) -> Result<ResponseValues> {
        if self.websocket.is_some() {
            return self
                .checked_headers
                .take()
                .context("missing WebSocket handshake assertion");
        }
        if !self.streaming {
            if let Some(decoded) =
                decoded_body(&self.source_body, &self.source_headers, self.limit)?
            {
                self.source_body = decoded;
            }
            if let Some(decoded) =
                decoded_body(&self.actual_body, &self.target_headers, self.limit)?
            {
                self.actual_body = bytes::Bytes::from(decoded).into();
            }
            if self.checked_headers.as_ref().is_some_and(|checked| {
                checked.identities.is_empty() && checked.inferences.is_empty()
            }) && let Some(findings) = verification
                .assertions
                .verify_session_json(&self.source_body, &self.actual_body)
            {
                return Ok(ResponseValues {
                    findings: findings?,
                    ..Default::default()
                });
            }
        }
        self.expected["body"] = capture_body(&self.source_body);
        let values = self.assert(verification, false)?;
        if !self.streaming {
            references.observe(&self.source_body, &self.actual_body, &values.identities);
        }
        Ok(values)
    }

    fn assert(&self, verification: Verification<'_>, headers_only: bool) -> Result<ResponseValues> {
        let Verification {
            id,
            request,
            request_headers,
            request_sent_at,
            source,
            policy,
            assertions,
        } = verification;
        let body = if headers_only {
            &[]
        } else {
            &self.actual_body[..]
        };
        let target = json!({
            "version": 1, "status": self.target_status, "headers": self.target_headers,
            "body": capture_body(body), "request_headers": request_headers,
            "request_sent_at": request_sent_at, "response_completed_at": self.target_headers_at,
        });
        let options = ResponseAssertionOptions {
            case_id: id.to_string(),
            request: source.to_owned(),
            expected_response: source.to_owned(),
            actual_response: source.to_owned(),
            policy: policy.to_owned(),
        };
        let (request, source, target) = (
            serde_json::to_vec(request)?,
            serde_json::to_vec(&self.expected)?,
            serde_json::to_vec(&target)?,
        );
        let proof = if headers_only {
            assertions.assert_recorded_response_headers(options, &request, &source, &target)?
        } else {
            assertions.assert_recorded_response(
                options,
                &request,
                &source,
                &target,
                &Default::default(),
            )?
        };
        if let Some(first) = proof.differences.first()
            && !proof.passed
        {
            let pointer: String = first.pointer.chars().take(256).collect();
            anyhow::bail!(
                "Target primary HTTP response differs ({} differences). First difference {:?} at {:?}.",
                proof.differences.len(),
                first.kind,
                pointer,
            );
        }
        ensure!(proof.passed, "Target primary HTTP response differs");
        // The response head has its own Source sequence. Do not publish
        // its differences again when the body requires the full assertion.
        let mut findings = Vec::new();
        if headers_only || self.checked_headers.is_none() {
            findings.extend(
                proof
                    .deferred_header_differences
                    .into_iter()
                    .map(|header| Finding::ResponseHeader { header }),
            );
        }
        findings.extend(
            proof
                .deferred_optional_differences
                .into_iter()
                .map(Finding::ResponseOptional),
        );
        Ok(ResponseValues {
            identities: proof.identity_pairs,
            inferences: proof.inferences,
            findings,
        })
    }
}

fn sse_timestamp_ping(frame: &[u8]) -> bool {
    frame
        .strip_prefix(b": ping - ")
        .and_then(|value| value.strip_suffix(b"+00:00\r\n\r\n"))
        .filter(|value| value.len() == 26)
        .and_then(|value| std::str::from_utf8(value).ok())
        .is_some_and(|stamp| {
            chrono::NaiveDateTime::parse_from_str(stamp, "%Y-%m-%d %H:%M:%S%.6f").is_ok()
        })
}

pub(super) struct Verification<'a> {
    pub(super) id: Uuid,
    pub(super) request: &'a Value,
    pub(super) request_headers: &'a Headers,
    pub(super) request_sent_at: DateTime<Utc>,
    pub(super) source: &'a Path,
    pub(super) policy: &'a Path,
    pub(super) assertions: &'a ResponseAssertionRuntime,
}

fn decoded_body(bytes: &[u8], headers: &Headers, limit: usize) -> Result<Option<Vec<u8>>> {
    let Some(encoding) = headers.get(header::CONTENT_ENCODING.as_str()) else {
        return Ok(None);
    };
    let body = traffic_engine_verification::http::content_encoding::decode(
        bytes,
        &encoding.join(","),
        limit,
    )?;
    ensure!(
        !body.truncated,
        "decoded primary HTTP body exceeds the response budget"
    );
    Ok(Some(body.body))
}

fn capture_body(bytes: &[u8]) -> Value {
    json!({"encoding": "base64", "data": STANDARD.encode(bytes), "truncated": false})
}

pub(super) fn snapshot_headers(headers: &HeaderMap) -> Headers {
    let mut result = Headers::new();
    for (name, value) in headers {
        result.entry(name.as_str().into()).or_default().push(
            value
                .to_str()
                .map_or_else(|_| STANDARD.encode(value.as_bytes()), str::to_owned),
        );
    }
    result
}
