//! Record ordinary header differences after the response comparison has applied its rules.

use std::collections::BTreeSet;

use hyper::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};

use super::{HeaderMapSnapshot, ResponseAssertionCaseReport, ResponseDifferenceKind};

pub(in super::super) fn defer_ordinary(
    expected: Option<&HeaderMapSnapshot>,
    actual: Option<&HeaderMapSnapshot>,
    declared: impl Fn(&str, &str) -> bool,
    report: &mut ResponseAssertionCaseReport,
) {
    let mut differing = BTreeSet::new();
    let path = &report.path;
    report.differences.retain(|difference| {
        use ResponseDifferenceKind::{
            HeaderMissingActual, HeaderUnexpectedActual, HeaderValueMismatch,
        };

        if !matches!(
            difference.kind,
            HeaderMissingActual | HeaderUnexpectedActual | HeaderValueMismatch
        ) {
            return true;
        }
        let Some(name) = difference
            .pointer
            .strip_prefix("$headers/")
            .and_then(|name| HeaderName::from_bytes(name.as_bytes()).ok())
        else {
            return true;
        };
        if declared(name.as_str(), path)
            || traffic_protocol_http::header_values::is_framing_or_integrity(&name)
            || name.as_str() == "upgrade"
            || name.as_str().starts_with("sec-websocket-")
        {
            return true;
        }
        let values = [expected, actual]
            .into_iter()
            .flatten()
            .flat_map(|headers| {
                headers
                    .iter()
                    .filter(|(key, _)| key.eq_ignore_ascii_case(name.as_str()))
                    .flat_map(|(_, values)| values)
            });
        if values.into_iter().any(|value| {
            matches!(
                value.as_str(),
                "<redacted>" | "<encrypted>" | "<unavailable>"
            ) || value.starts_with("traffic-e2e:enc:")
                || name == CONTENT_TYPE && stream_content_type(value)
                || name.as_str() == "location"
                    && traffic_policy_value::auth::presigned_url_candidate(value)
        }) {
            return true;
        }
        differing.insert(name.as_str().to_owned());
        false
    });
    report.deferred_header_differences = differing.into_iter().collect();
}

fn stream_content_type(value: &str) -> bool {
    let Ok(value) = HeaderValue::from_str(value) else {
        return true;
    };
    let mut headers = HeaderMap::with_capacity(1);
    headers.insert(CONTENT_TYPE, value);
    traffic_protocol_http::stream_capture::has_stream_content_type(&headers)
}
