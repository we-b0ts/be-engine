//! Request metadata exchanged only between the application SDK and the engine.
use anyhow::{Context, Result, ensure};
use traffic_model::observation::{RequestObservation, RequestScope};
use uuid::Uuid;

use crate::headers::HeaderSnapshot;

pub const REQUEST_META_HEADER: &str = "x-traffic-e2e-request-meta";

pub fn take_header(headers: &mut hyper::HeaderMap) -> Result<Option<RequestObservation>> {
    ensure!(
        headers.get_all(REQUEST_META_HEADER).iter().count() <= 1,
        "duplicate HTTP request metadata header"
    );
    headers
        .remove(REQUEST_META_HEADER)
        .map(|value| parse(value.to_str()?))
        .transpose()
}

pub(crate) fn take_snapshot(headers: &mut HeaderSnapshot) -> Result<Option<RequestObservation>> {
    let Some(values) = headers.remove(REQUEST_META_HEADER) else {
        return Ok(None);
    };
    ensure!(values.len() == 1, "duplicate HTTP request metadata header");
    parse(&values[0]).map(Some)
}

fn parse(value: &str) -> Result<RequestObservation> {
    let mut fields = value.split_ascii_whitespace();
    let case = fields
        .next()
        .context("HTTP dependency request is missing Case ID")?;
    let task = fields
        .next()
        .context("HTTP request metadata is missing Task ID")?;
    let operation = fields
        .next()
        .context("HTTP request metadata is missing operation ID")?;
    ensure!(
        fields.next().is_none(),
        "HTTP request metadata must contain three fields"
    );
    let scope = if case == "-" {
        RequestScope::Process
    } else {
        RequestScope::Case {
            case_id: id(case, "Case ID")?,
        }
    };
    Ok(RequestObservation {
        scope,
        task_id: id(task, "Task ID")?,
        operation_id: id(operation, "operation ID")?,
    })
}

fn id(value: &str, name: &str) -> Result<Uuid> {
    let value = Uuid::parse_str(value).with_context(|| format!("invalid HTTP request {name}"))?;
    ensure!(!value.is_nil(), "HTTP request {name} must be nonzero");
    Ok(value)
}

pub(crate) fn request_path(uri: &str) -> &str {
    uri.split_once('?').map_or(uri, |(path, _)| path)
}
