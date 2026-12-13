//! Preserve the wire shape of URL-encoded forms during field comparison.
use std::{borrow::Cow, collections::BTreeSet};

use traffic_policy_value::auth::decode_uri_component;
use traffic_protocol::message::ProjectedMessage;

use crate::message::{has_presigned_query_marker, header_signature_covers_uri, request_integrity};

const BODY: &str = "/body";
const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_FIELDS: usize = 64;

pub fn is_urlencoded(message: &ProjectedMessage) -> bool {
    let headers = &message.structure["headers"];
    if headers["content-type"].as_u64() != Some(1) || headers.get("content-encoding").is_some() {
        return false;
    }
    let Some(content_type) = message
        .values
        .get("/headers/content-type/0")
        .and_then(|value| std::str::from_utf8(&value.bytes).ok())
    else {
        return false;
    };
    let mut parts = content_type.split(';').map(str::trim);
    parts
        .next()
        .is_some_and(|media| media.eq_ignore_ascii_case("application/x-www-form-urlencoded"))
        && parts
            .next()
            .is_none_or(|parameter| parameter.eq_ignore_ascii_case("charset=utf-8"))
        && parts.next().is_none()
}

pub fn matches_values(
    source: &ProjectedMessage,
    target: &ProjectedMessage,
    mut matches_value: impl FnMut(&str, &str, &str) -> bool,
) -> bool {
    if [source, target].into_iter().any(|message| {
        !is_urlencoded(message)
            || request_integrity(message).exact_values.contains(&BODY)
            || header_signature_covers_uri(message)
            || has_presigned_query_marker(&message.structure)
    }) {
        return false;
    }
    let (Some(source), Some(target)) = (fields(source), fields(target)) else {
        return false;
    };
    source.len() == target.len()
        && source.iter().zip(&target).all(|(before, after)| {
            before.name == after.name
                && (before.raw_value == after.raw_value
                    || (before.value != after.value
                        && decode_uri_component(before.name, true)
                            .is_some_and(|name| matches_value(&name, &before.value, &after.value))))
        })
}

struct Field<'a> {
    name: &'a str,
    raw_value: &'a str,
    value: Cow<'a, str>,
}

fn fields(message: &ProjectedMessage) -> Option<Vec<Field<'_>>> {
    let body = std::str::from_utf8(&message.values.get(BODY)?.bytes).ok()?;
    if body.is_empty() || body.len() > MAX_BODY_BYTES || body.bytes().any(|b| b.is_ascii_control())
    {
        return None;
    }
    let mut names = BTreeSet::new();
    let mut fields = Vec::new();
    for part in body.split('&') {
        let (name, raw_value) = part.split_once('=')?;
        let decoded_name = decode_uri_component(name, true)?;
        if decoded_name.is_empty()
            || decoded_name.chars().any(char::is_control)
            || fields.len() == MAX_FIELDS
            || !names.insert(decoded_name)
        {
            return None;
        }
        let value = decode_uri_component(raw_value, true)?;
        if value.chars().any(char::is_control) {
            return None;
        }
        fields.push(Field {
            name,
            raw_value,
            value,
        });
    }
    Some(fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::RequestMessage;
    use traffic_protocol::message::ProtocolMessage;

    fn form(body: &'static str) -> RequestMessage {
        RequestMessage {
            method: "POST".into(),
            uri: "/token".into(),
            headers: [(
                "content-type".into(),
                vec!["application/x-www-form-urlencoded".into()],
            )]
            .into(),
            body: body.into(),
            observation: None,
        }
    }

    #[test]
    fn form_only_reuses_an_observed_pair_at_the_original_field() {
        let source = form("code=fixed&value=source%2Dtoken").project().unwrap();
        let matches = |field: &str, before: &str, after: &str| {
            field == "value" && before == "source-token" && after == "target-token"
        };
        let target = form("code=fixed&value=target-token").project().unwrap();
        assert!(matches_values(&source, &target, matches));
        assert!(!matches_values(&source, &target, |_, _, _| false));
        for body in [
            "code=changed&value=target-token",
            "value=target-token&code=fixed",
            "code=fixed&%76alue=target-token",
            "code=fixed&value=target-token&value=target-token",
            "code=fixed&value=target%0",
            "code=fixed&value=source-token",
        ] {
            assert!(!matches_values(
                &source,
                &form(body).project().unwrap(),
                matches
            ));
        }
        let mut signed = form("code=fixed&value=target-token");
        signed
            .headers
            .insert("content-digest".into(), vec!["sha-256=:digest:".into()]);
        assert!(!matches_values(
            &source,
            &signed.project().unwrap(),
            matches
        ));
    }
}
