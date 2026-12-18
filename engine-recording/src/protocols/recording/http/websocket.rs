//! The HTTP request owns both directions of a managed WebSocket dependency.
use super::dependency::{HttpCaptureContext, closed_response};
use crate::protocols::recording::events::{RecorderEvent, redact_headers};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use hyper::{Request, Response, StatusCode, body::Incoming, upgrade::OnUpgrade};
use std::time::Instant;
use tokio_tungstenite::tungstenite::{Message, protocol::Role};
use traffic_model::trace::OutputKind;
use traffic_protocol_http::{
    session_websocket::{self as ws, Sender},
    stream::{ResponseChunk, ResponseStream},
};

// Both directions share one encoded dependency transcript.
const MAX_TRANSCRIPT_BYTES: usize = 1 << 30;

fn check_transcript_size(stored: usize, next: usize) -> Result<()> {
    ensure!(
        stored.saturating_add(next) <= MAX_TRANSCRIPT_BYTES,
        "dependency WebSocket transcript exceeds 1 GiB"
    );
    Ok(())
}

pub fn offer(
    state: &crate::AppState,
    req: &mut Request<Incoming>,
) -> Option<(OnUpgrade, hyper::header::HeaderValue)> {
    if !state.session_events()
        || req.method() != hyper::Method::GET
        || !ws::is_upgrade(req.headers())
    {
        return None;
    }
    let key = req.headers().get(hyper::header::SEC_WEBSOCKET_KEY)?.clone();
    Some((hyper::upgrade::on(req), key))
}

pub fn response(
    mut upstream: Response<Incoming>,
    offer: Option<(OnUpgrade, hyper::header::HeaderValue)>,
    mut context: HttpCaptureContext,
) -> Response<http_body_util::combinators::BoxBody<Bytes, std::io::Error>> {
    let mut response = closed_response();
    let Some((client, _)) =
        offer.filter(|(_, key)| ws::check_handshake(key.as_bytes(), upstream.headers()).is_ok())
    else {
        if context.state.session_events() {
            context
                .state
                .fail_session_recording("unexpected or invalid dependency upgrade");
        }
        *response.status_mut() = StatusCode::BAD_GATEWAY;
        return response;
    };
    *response.status_mut() = upstream.status();
    *response.headers_mut() = upstream.headers().clone();
    ws::set_upgrade(response.headers_mut());
    context.event.response_headers = Some(redact_headers(
        response.headers(),
        &context.state.config().recording.redact_headers,
    ));
    context.event.response_status = Some(101);
    let device = hyper::upgrade::on(&mut upstream);
    let head = context.targets.prepare_output(OutputKind::Headers);
    tokio::spawn(async move {
        let result = async {
            let head = head.context("missing dependency WebSocket header reservation")?;
            let (client, device) = tokio::try_join!(client, device)?;
            head.commit();
            pump(&mut context, client, device).await
        }
        .await;
        if let Err(error) = result {
            if let Some(capture) = &context.targets.capture {
                capture.note_terminal("websocket_capture_incomplete".into(), false);
            }
            context.state.fail_session_recording(error);
        } else {
            context.state.record_event_for_targets(
                RecorderEvent::HttpExchange(context.event),
                context.targets,
            );
        }
    });
    response
}

async fn pump(
    context: &mut HttpCaptureContext,
    client: hyper::upgrade::Upgraded,
    device: hyper::upgrade::Upgraded,
) -> Result<()> {
    let limit = context.state.config().recording.max_body_bytes;
    let mut client = ws::open(client, Role::Server, limit).await;
    let mut device = ws::open(device, Role::Client, limit).await;
    let mut flushed = Instant::now();
    let elapsed = |at: Instant| at.saturating_duration_since(context.started).as_millis() as u64;
    let mut stream = ResponseStream {
        version: 2,
        headers_ms: elapsed(flushed),
        chunks: vec![],
        end_ms: 0,
        complete: false,
        stopped_at_source_exit: false,
        trailers: None,
    };
    let mut payload = Vec::new();
    let (end, boundary) = loop {
        let (sender, message) = tokio::select! {
            message = client.next() => (Sender::Client, message),
            message = device.next() => (Sender::Server, message),
        };
        let (from, to) = match sender {
            Sender::Client => (&mut client, &mut device),
            Sender::Server => (&mut device, &mut client),
        };
        let message = match message {
            Some(Ok(message)) => message,
            _ if context.termination.engine_stopped() => {
                let transport = context.termination.connection_observation();
                let exit = transport
                    .engine_stop_boundary()
                    .context("WebSocket cleanup without Source exit")?;
                ensure!(
                    flushed <= exit
                        && transport
                            .connection_end_before(traffic_model::TerminationSide::Client, exit)
                            .is_none(),
                    "unproven dependency WebSocket prefix at Source exit"
                );
                stream.stopped_at_source_exit = true;
                break (OutputKind::TargetStop, exit);
            }
            _ => anyhow::bail!("dependency WebSocket ended without close from {sender:?}"),
        };
        match message {
            Message::Ping(_) => {
                from.flush().await?;
                continue;
            }
            Message::Pong(_) => continue,
            _ => {}
        }
        let bytes = ws::encode(sender, &message)?;
        let start = payload.len();
        check_transcript_size(start, bytes.len())?;
        payload.extend_from_slice(&bytes);
        let close = message.is_close();
        let receipt = context
            .targets
            .prepare_output(OutputKind::Part)
            .context("missing dependency WebSocket part reservation")?;
        to.send(message).await?;
        flushed = Instant::now();
        receipt.commit();
        context.targets.note_stream_tail_activity();
        stream.chunks.push(ResponseChunk {
            start,
            end: payload.len(),
            at_ms: elapsed(flushed),
        });
        if close {
            let _ = from.flush().await;
            stream.complete = true;
            break (OutputKind::End, Instant::now());
        }
    };
    stream.end_ms = elapsed(boundary);
    stream.validate_prefix(payload.len())?;
    context
        .targets
        .prepare_output(end)
        .context("missing dependency WebSocket end reservation")?
        .commit();
    context.event.duration_ms = u128::from(stream.end_ms);
    context.event.timestamp = crate::dependency::termination::observed_wall_time(boundary);
    context.event.response_body = Some(Bytes::from(payload).into());
    context.event.response_stream = Some(stream);
    Ok(())
}

#[test]
fn transcript_budget_is_independent_of_message_limit() {
    assert!(check_transcript_size(64 << 20, 1).is_ok());
    assert!(check_transcript_size((1 << 30) - 1, 1).is_ok());
    assert!(check_transcript_size(1 << 30, 1).is_err());
}
