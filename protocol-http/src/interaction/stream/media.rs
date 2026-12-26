//! Select the same HTTP stream framing on the wire and in recorded snapshots.

use super::Protocol;
use crate::headers::HeaderSnapshot;

pub fn media_protocol(value: &str) -> Option<Protocol> {
    let mime = value.split_once(';').map_or(value, |(mime, _)| mime).trim();
    if mime.eq_ignore_ascii_case("text/event-stream") {
        Some(Protocol::Sse)
    } else if mime.eq_ignore_ascii_case("application/x-ndjson")
        || mime.eq_ignore_ascii_case("application/ndjson")
    {
        Some(Protocol::Ndjson)
    } else if mime.eq_ignore_ascii_case("application/octet-stream") {
        Some(Protocol::RawStream)
    } else {
        None
    }
}

pub fn response_protocol(headers: &hyper::HeaderMap) -> Option<Protocol> {
    select(
        headers
            .get_all(hyper::header::CONTENT_TYPE)
            .iter()
            .filter_map(|value| value.to_str().ok()),
    )
}

/// Raw bytes may be an ordinary finite body. Only event formats require chunk timing.
pub fn event_stream_protocol(headers: &HeaderSnapshot) -> Option<Protocol> {
    let values = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .flat_map(|(_, values)| values.iter().map(String::as_str));
    select(values).filter(is_event_format)
}

pub fn is_event_media_type(value: &str) -> bool {
    media_protocol(value).as_ref().is_some_and(is_event_format)
}

fn is_event_format(protocol: &Protocol) -> bool {
    matches!(protocol, Protocol::Sse | Protocol::Ndjson)
}

// Multiple field lines can occur in captured traffic. An earlier non-streaming
// field must never hide the need for timing evidence. Preserve SSE precedence.
fn select<'a>(values: impl Iterator<Item = &'a str>) -> Option<Protocol> {
    let mut selected = None;
    for protocol in values.filter_map(media_protocol) {
        match protocol {
            Protocol::Sse => return Some(protocol),
            Protocol::Ndjson => selected = Some(protocol),
            _ if selected.is_none() => selected = Some(protocol),
            _ => {}
        }
    }
    selected
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::{HeaderMap, header::CONTENT_TYPE};

    #[test]
    fn recorded_and_wire_fields_agree_on_event_framing_without_forcing_raw_streams() {
        let mut headers = HeaderMap::new();
        assert_eq!(response_protocol(&headers), None);
        for (value, wire, event) in [
            ("application/octet-stream", Protocol::RawStream, None),
            (
                "Application/X-Ndjson; charset=UTF-8",
                Protocol::Ndjson,
                Some(Protocol::Ndjson),
            ),
            ("text/EVENT-stream", Protocol::Sse, Some(Protocol::Sse)),
            ("application/ndjson", Protocol::Sse, Some(Protocol::Sse)),
        ] {
            headers.append(CONTENT_TYPE, value.parse().unwrap());
            assert_eq!(response_protocol(&headers), Some(wire));
            let snapshot = crate::headers::capture(&headers);
            assert_eq!(event_stream_protocol(&snapshot), event);
        }
        assert!(!is_event_media_type("application/octet-stream"));
        assert!(!is_event_media_type("text/event-streams"));
        assert!(is_event_media_type(" APPLICATION/NDJSON ; charset=utf-8"));
    }
}
