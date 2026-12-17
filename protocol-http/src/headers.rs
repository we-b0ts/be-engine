//! Native HTTP header normalization and comparison modes.
pub mod audit;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::collections::{BTreeMap, BTreeSet};
pub type HeaderSnapshot = BTreeMap<String, Vec<String>>;

pub(crate) const ACCEPT_ENCODING: &str = "accept-encoding";
pub(crate) const TRACEPARENT: &str = "traceparent";

const TRANSPORT_HEADERS: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "content-length",
    "te",
    "trailer",
    "upgrade",
    "proxy-authorization",
];
const IGNORED_HEADERS: &[&str] = &[
    "user-agent",
    ACCEPT_ENCODING,
    TRACEPARENT,
    "tracestate",
    "b3",
    "x-correlation-id",
    "x-amzn-trace-id",
    "x-cloud-trace-context",
    // Stainless SDK diagnostics describe the client runtime and retry policy.
    "x-stainless-arch",
    "x-stainless-async",
    "x-stainless-lang",
    "x-stainless-os",
    "x-stainless-package-version",
    "x-stainless-retry-count",
    "x-stainless-runtime",
    "x-stainless-runtime-version",
    "x-stainless-timeout",
];
const IGNORED_PREFIXES: &[&str] = &["x-b3-", "x-datadog-"];

/// Headers whose transport or client metadata is outside the default audit.
pub fn ignored_by_default(name: &str) -> bool {
    TRANSPORT_HEADERS.contains(&name)
        || name.starts_with("x-recorder-")
        || IGNORED_HEADERS.contains(&name)
        || IGNORED_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Ignore,
    Observe,
    Presence,
    SourcePresence,
    Strict,
}

pub fn normalized(headers: &HeaderSnapshot) -> HeaderSnapshot {
    let mut normalized = HeaderSnapshot::new();
    for (name, values) in headers {
        normalized
            .entry(name.to_ascii_lowercase())
            .or_default()
            .extend(
                values
                    .iter()
                    .map(|value| value.trim_matches([' ', '\t']).to_string()),
            );
    }
    normalized
}

fn deferred_request_header(name: &str) -> bool {
    !TRANSPORT_HEADERS.contains(&name)
        && !crate::message::is_request_integrity_header(name)
        && name != "expect"
        && !name.starts_with("sec-websocket-")
}

/// Keep the complete request structure except ordinary header occurrences.
pub fn request_structure_without_deferred_headers(
    structure: &serde_json::Value,
) -> Option<serde_json::Value> {
    structure.get("method")?.as_str()?;
    structure.get("uri")?.as_object()?;
    let headers = structure.get("headers")?.as_object()?;
    let mut structure = structure.clone();
    let protected = headers
        .iter()
        .filter(|(name, _)| !deferred_request_header(name))
        .map(|(name, count)| (name.clone(), count.clone()))
        .collect();
    structure["headers"] = serde_json::Value::Object(protected);
    Some(structure)
}

/// Map a physical header occurrence to its normalized finding name.
pub fn deferred_request_header_name(location: &str) -> Option<String> {
    let (name, occurrence) = location.strip_prefix("/headers/")?.split_once('/')?;
    occurrence.parse::<usize>().ok()?;
    let name = name.replace("~0", "~");
    deferred_request_header(&name).then_some(name)
}

pub fn exact_contract_match(expected: &HeaderSnapshot, actual: &HeaderSnapshot) -> bool {
    let filter = |headers: &HeaderSnapshot| {
        normalized(headers)
            .into_iter()
            .filter(|(name, _)| mode(name, &BTreeSet::new()) != Mode::Ignore)
            .collect::<HeaderSnapshot>()
    };
    filter(expected) == filter(actual)
}

/// Match the native audit's acceptance modes. Body contracts cannot turn
/// presence-only credentials or observational negotiation into exact values.
pub fn native_contract_match(expected: &HeaderSnapshot, actual: &HeaderSnapshot) -> bool {
    let expected = normalized(expected);
    let actual = normalized(actual);
    let connection_headers = [&expected, &actual]
        .into_iter()
        .filter_map(|headers| headers.get("connection"))
        .flatten()
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    expected.keys().chain(actual.keys()).all(|name| {
        let before = expected.get(name);
        let after = actual.get(name);
        match mode(name, &connection_headers) {
            Mode::Ignore | Mode::Observe => true,
            Mode::Presence => before.is_some() == after.is_some(),
            Mode::SourcePresence => before.is_none() || after.is_some(),
            Mode::Strict => {
                if before.is_some_and(|values| values.iter().any(|value| value == "<redacted>")) {
                    before.is_some() == after.is_some()
                } else {
                    before == after
                }
            }
        }
    })
}

pub fn mode(name: &str, connection_headers: &BTreeSet<String>) -> Mode {
    if ignored_by_default(name) || connection_headers.contains(name) {
        Mode::Ignore
    } else if name == "x-request-id" {
        Mode::SourcePresence
    } else if matches!(name, "content-type" | "accept" | "accept-language") {
        Mode::Observe
    } else if matches!(name, "authorization" | "cookie") {
        Mode::Presence
    } else {
        Mode::Strict
    }
}

pub fn protected(name: &str) -> bool {
    matches!(name, "authorization" | "cookie" | "set-cookie")
        || [
            "token",
            "secret",
            "password",
            "credential",
            "api-key",
            "apikey",
            "signature",
            "session",
        ]
        .iter()
        .any(|part| name.contains(part))
}

pub fn capture(headers: &hyper::HeaderMap) -> HeaderSnapshot {
    let mut snapshot = HeaderSnapshot::new();
    for (name, value) in headers {
        snapshot.entry(name.as_str().to_string()).or_default().push(
            value
                .to_str()
                .map(ToOwned::to_owned)
                .unwrap_or_else(|_| STANDARD.encode(value.as_bytes())),
        );
    }
    snapshot
}

pub const X_REQUEST_ID: &str = "x-request-id";

pub const STANDARD_RESPONSE_HEADERS: [&str; 15] = [
    "access-control-allow-credentials",
    "access-control-allow-headers",
    "access-control-allow-methods",
    "access-control-allow-origin",
    "access-control-expose-headers",
    "access-control-max-age",
    "allow",
    "cache-control",
    "content-disposition",
    "content-type",
    "location",
    "sec-websocket-protocol",
    "vary",
    "www-authenticate",
    X_REQUEST_ID,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_accept_independently_of_sdk_diagnostics() {
        let source = HeaderSnapshot::from([
            ("Accept".into(), vec!["application/json".into()]),
            ("X-Stainless-Lang".into(), vec!["python".into()]),
            ("X-Stainless-Timeout".into(), vec!["30".into()]),
        ]);
        let mut target = HeaderSnapshot::from([("accept".into(), vec!["application/json".into()])]);

        assert!(exact_contract_match(&source, &target));
        target.insert("accept".into(), vec!["text/plain".into()]);
        assert!(!exact_contract_match(&source, &target));
    }
}
