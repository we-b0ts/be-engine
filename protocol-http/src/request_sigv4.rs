//! Automatic and explicitly scoped outbound comparison for AWS SigV4 headers.
use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;
use traffic_contract::time::{TimestampFormat, parse_timestamp};
use traffic_protocol::{
    connection::Endpoint,
    message::{ProjectedMessage, ProtocolMessage},
    observation::format_endpoint,
};

use crate::{
    headers::HeaderSnapshot,
    message::{RequestLocation, RequestView, header_locations},
    request_metadata::wire_request,
};

const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const AUTHORIZATION_LOCATION: &str = "/headers/authorization/0";

pub use traffic_protocol_http_rules::request_sigv4::{
    SigV4Authorization, SigV4RequestRule, validate_rules,
};

pub fn request(
    rules: &[SigV4RequestRule],
    endpoint: &Endpoint,
    raw: Arc<dyn ProtocolMessage>,
    source: Option<&Value>,
) -> Result<Arc<dyn ProtocolMessage>> {
    let Some(http) = wire_request(raw.as_ref()) else {
        return Ok(raw);
    };
    if !rules.is_empty() {
        let host = format_endpoint(&endpoint.host, endpoint.port);
        let uri: hyper::Uri = http.uri.parse()?;
        if !rules.iter().any(|rule| {
            rule.host == host
                && match (&rule.method, &rule.path, &rule.query) {
                    (None, None, None) => true,
                    (Some(method), Some(path), query) => {
                        method == &http.method
                            && path == uri.path()
                            && query.as_deref() == uri.query()
                    }
                    _ => false,
                }
        }) {
            return Ok(raw);
        }
    }
    let Some(authorization) = Authorization::parse(&http.headers) else {
        return Ok(raw);
    };
    let mut projection =
        http.project_request_with_headers(RequestView::Match, &authorization.signed_headers)?;
    let value = projection
        .values
        .get_mut(AUTHORIZATION_LOCATION)
        .expect("parsed SigV4 authorization is projected");
    *value = value
        .clone()
        .with_equivalent_bytes(authorization.comparable());
    Ok(Arc::new(SigV4Request {
        projection,
        raw,
        allow_raw_alternative: source.is_none(),
    }))
}

/// The single valid signing date, independent of the selected authorization rule.
pub fn amz_date(request: &dyn ProtocolMessage) -> Option<&str> {
    let raw = request
        .as_any()
        .and_then(|raw| raw.downcast_ref::<SigV4Request>())
        .map_or(request, |request| request.raw.as_ref());
    signing_date(&wire_request(raw)?.headers)
}

fn signing_date(headers: &HeaderSnapshot) -> Option<&str> {
    let value = single_header(headers, "x-amz-date")?;
    parse_timestamp(&Value::String(value.into()), TimestampFormat::AmzDate, None).ok()?;
    Some(value)
}

fn single_header<'a>(headers: &'a HeaderSnapshot, name: &str) -> Option<&'a str> {
    let mut values = header_values(headers, name);
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

fn header_values<'a>(headers: &'a HeaderSnapshot, name: &str) -> impl Iterator<Item = &'a str> {
    headers
        .iter()
        .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
        .flat_map(|(_, values)| values.iter().map(|value| value.trim_matches([' ', '\t'])))
}

struct Authorization<'a> {
    access_key_id: &'a str,
    scope: &'a str,
    signed_headers: Vec<&'a str>,
}

impl<'a> Authorization<'a> {
    fn parse(headers: &'a HeaderSnapshot) -> Option<Self> {
        let value = single_header(headers, "authorization")?;
        if value.len() > 8192 {
            return None;
        }
        let (algorithm, parameters) = value.split_once(' ')?;
        if algorithm != ALGORITHM {
            return None;
        }
        let [credential, signed, signature] = authorization_fields(parameters)?;
        if signature.len() != 64
            || !signature
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return None;
        }
        let (access_key_id, remainder) = credential.split_once('/')?;
        let (date, scope) = remainder.split_once('/')?;
        let mut scope_segments = scope.split('/');
        let region = scope_segments.next()?;
        let service = scope_segments.next()?;
        if !valid_scope_name(region)
            || !valid_scope_name(service)
            || scope_segments.next() != Some("aws4_request")
            || scope_segments.next().is_some()
            || access_key_id.is_empty()
            || !access_key_id.bytes().all(|byte| byte.is_ascii_graphic())
            || signing_date(headers)?.get(..8)? != date
        {
            return None;
        }
        let signed_headers = signed.split(';').collect::<Vec<_>>();
        if !signed_headers.contains(&"host")
            || !signed_headers.contains(&"x-amz-date")
            || signed_headers.windows(2).any(|pair| pair[0] >= pair[1])
            || signed_headers.iter().any(|name| {
                *name == "authorization"
                    || name.bytes().any(|byte| byte.is_ascii_uppercase())
                    || hyper::header::HeaderName::from_bytes(name.as_bytes()).is_err()
                    || header_values(headers, name).next().is_none()
            })
        {
            return None;
        }
        Some(Self {
            access_key_id,
            scope,
            signed_headers,
        })
    }

    fn comparable(&self) -> String {
        format!(
            "{ALGORITHM} Credential={}/{}, SignedHeaders={}",
            self.access_key_id,
            self.scope,
            self.signed_headers.join(";"),
        )
    }
}

fn valid_scope_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn authorization_fields(parameters: &str) -> Option<[&str; 3]> {
    let mut fields = [None; 3];
    for parameter in parameters.split(',') {
        let (name, value) = parameter.trim_matches([' ', '\t']).split_once('=')?;
        let position = match name {
            "Credential" => 0,
            "SignedHeaders" => 1,
            "Signature" => 2,
            _ => return None,
        };
        if fields[position].replace(value).is_some() {
            return None;
        }
    }
    let [Some(credential), Some(signed), Some(signature)] = fields else {
        return None;
    };
    Some([credential, signed, signature])
}

pub(crate) fn signed_header_names(parameters: &str) -> Option<impl Iterator<Item = &str>> {
    let [_, names, _] = authorization_fields(parameters)?;
    Some(names.split(';'))
}

struct SigV4Request {
    projection: ProjectedMessage,
    raw: Arc<dyn ProtocolMessage>,
    allow_raw_alternative: bool,
}

impl ProtocolMessage for SigV4Request {
    fn request_observation(&self) -> Option<&traffic_model::observation::RequestObservation> {
        self.raw.request_observation()
    }

    fn replay_has_isolated_storage(&self) -> bool {
        self.raw.replay_has_isolated_storage()
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn exact_request_alternative(&self) -> Option<&dyn ProtocolMessage> {
        self.allow_raw_alternative.then_some(self.raw.as_ref())
    }

    fn project(&self) -> Result<ProjectedMessage> {
        Ok(ProjectedMessage {
            structure: self.projection.structure.clone(),
            values: self.projection.values.clone(),
        })
    }

    fn document_slots(&self) -> Result<Option<Vec<String>>> {
        self.raw.document_slots()
    }

    fn position_kind(&self) -> &'static str {
        self.raw.position_kind()
    }

    fn position_operation(&self) -> &str {
        self.raw.position_operation()
    }

    fn locate(&self, selector: &Value) -> Result<Vec<String>> {
        match serde_json::from_value::<RequestLocation>(selector.clone())? {
            RequestLocation::Request => Ok(self.projection.values.keys().cloned().collect()),
            RequestLocation::Header { name, index } => {
                let name = name.to_ascii_lowercase();
                match self.projection.structure["headers"][&name].as_u64() {
                    Some(count) => header_locations(&name, index, count as usize),
                    None => self.raw.locate(selector),
                }
            }
            _ => self.raw.locate(selector),
        }
    }

    fn evidence(&self, query: &Value) -> Result<Value> {
        self.raw.evidence(query)
    }
}

#[cfg(test)]
mod tests;
