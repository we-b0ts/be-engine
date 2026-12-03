//! HTTP signature and digest metadata owns the wire content it protects.
use serde_json::Value;
use traffic_policy_value::{RequestIntegrity, auth::decode_uri_component};
use traffic_protocol::message::ProjectedMessage;

const AUTHORIZATION: &str = "/headers/authorization/";

pub(crate) fn is_request_integrity_header(name: &str) -> bool {
    crate::header_values::is_integrity_header(name)
        || name == "x-amz-content-sha256"
        || name.starts_with("x-amz-checksum-")
}

fn authorization(message: &ProjectedMessage) -> impl Iterator<Item = (&str, &str)> {
    message
        .values
        .range(AUTHORIZATION.to_owned()..)
        .take_while(|(slot, _)| slot.starts_with(AUTHORIZATION))
        .filter_map(|(_, value)| std::str::from_utf8(&value.bytes).ok()?.split_once(' '))
}

fn aws(algorithm: &str) -> bool {
    matches!(algorithm, "AWS4-HMAC-SHA256" | "AWS4-ECDSA-P256-SHA256")
}

fn has_message_signature(structure: &Value) -> bool {
    ["signature", "signature-input"]
        .iter()
        .any(|name| structure["headers"].get(name).is_some())
}

pub fn header_signature_covers_uri(message: &ProjectedMessage) -> bool {
    has_message_signature(&message.structure)
        || authorization(message)
            .any(|(algorithm, _)| aws(algorithm) || algorithm.eq_ignore_ascii_case("signature"))
}

fn query_names(structure: &Value) -> impl Iterator<Item = (usize, &str)> {
    structure["uri"]["query"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .filter_map(|(index, part)| Some((index, part["name"].as_str()?)))
}

pub fn has_presigned_query_marker(structure: &Value) -> bool {
    query_names(structure).any(|(_, name)| {
        let matches = |name: &str| {
            ["X-Amz-Algorithm", "X-Amz-Signature"]
                .iter()
                .any(|marker| name.eq_ignore_ascii_case(marker))
        };
        matches(name)
            || name.contains('%')
                && decode_uri_component(name, true).is_some_and(|name| matches(&name))
    })
}

pub fn request_integrity(message: &ProjectedMessage) -> RequestIntegrity {
    let headers = message.structure["headers"].as_object();
    let message_signature = has_message_signature(&message.structure);
    let mut exact_body =
        headers.is_some_and(|headers| headers.keys().any(|name| is_request_integrity_header(name)));
    let mut exact_uri = message_signature;
    let mut result = RequestIntegrity {
        all_headers: message_signature,
        ..Default::default()
    };
    if headers.is_some_and(|headers| headers.contains_key("authorization")) {
        for (algorithm, parameters) in authorization(message) {
            if aws(algorithm) {
                exact_body = true;
                exact_uri = true;
                result
                    .headers
                    .extend(["authorization".into(), "x-amz-date".into()]);
                if parameters.len() <= 8192
                    && let Some(names) = crate::request_sigv4::signed_header_names(parameters)
                {
                    result.headers.extend(names.map(str::to_ascii_lowercase));
                }
            } else if algorithm.eq_ignore_ascii_case("signature") {
                exact_body = true;
                exact_uri = true;
                result.all_headers = true;
            }
        }
    }
    if has_presigned_query_marker(&message.structure) {
        exact_body = true;
        exact_uri = true;
        for (index, name) in query_names(&message.structure) {
            if !decode_uri_component(name, true)
                .is_some_and(|name| name.eq_ignore_ascii_case("X-Amz-SignedHeaders"))
            {
                continue;
            }
            if let Some(value) = message.values.get(&format!("/uri/query/{index}"))
                && value.bytes.len() <= 8192
                && let Ok(raw) = std::str::from_utf8(&value.bytes)
                && let Some(decoded) = decode_uri_component(raw, true)
            {
                result
                    .headers
                    .extend(decoded.split(';').map(str::to_ascii_lowercase));
            }
        }
    }
    if exact_body {
        result.exact_values = &["/body"];
    }
    if exact_uri {
        result.exact_structure = &["/uri"];
    }
    result
}
