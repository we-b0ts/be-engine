//! Ordinary path and query values use the same time and ID comparison as bodies.
use std::sync::Arc;

use traffic_contract::compare::{AnchorClocks, Comparison};
use traffic_policy_value::{
    DocumentPolicy,
    auth::{Matcher, decode_uri_component},
};
use traffic_protocol::{connection::Endpoint, message::ProjectedMessage};
use traffic_value::Value;

use super::QUERY;

pub(super) struct UriValues {
    authority: String,
    policy: Option<Arc<dyn DocumentPolicy>>,
}

impl UriValues {
    pub(super) fn new(endpoint: &Endpoint, policy: Option<Arc<dyn DocumentPolicy>>) -> Self {
        Self {
            authority: format!("[{}]:{}", endpoint.host, endpoint.port),
            policy,
        }
    }

    pub(super) fn compare(
        &self,
        source: &ProjectedMessage,
        target: &ProjectedMessage,
        slot: &str,
        query: bool,
        matcher: &Matcher,
        clocks: AnchorClocks,
    ) -> Option<Comparison> {
        let values = |message: &ProjectedMessage| {
            let raw = std::str::from_utf8(&message.values.get(slot)?.bytes).ok()?;
            let text = decode_uri_component(raw, query)?.into_owned();
            (text.len() <= traffic_contract::identity::MAX_STRING_BYTES
                && !matcher.requires_authentication(&text))
            .then_some(text)
        };
        let before = values(source)?;
        let after = values(target)?;
        if !query && before.is_empty() != after.is_empty() {
            return None;
        }
        let (position, field) = if query {
            let (name, occurrence) = query_parameter(source, slot)?;
            let pointer = name.replace('~', "~0").replace('/', "~1");
            (
                format!("{QUERY}{pointer}/{occurrence}"),
                Some(decode_uri_component(name, true)?),
            )
        } else {
            (slot.to_owned(), None)
        };
        let mut compared = if let Some(policy) = &self.policy {
            match field
                .as_ref()
                .and_then(|_| policy.session_string_identity_match(&before, &after))
            {
                Some(true) => {
                    let mut comparison = Comparison::default();
                    comparison
                        .evaluated
                        .insert("builtin.http.query_identity".into());
                    comparison
                }
                Some(false) => return None,
                None => {
                    if let Some(compared) = field.as_deref().and_then(|field| {
                        policy.compare_declared_string_identity(field, &before, &after, clocks)
                    }) {
                        compared
                    } else {
                        let before = Value::String(before);
                        let after = Value::String(after);
                        policy.compare(&before, &after, &[], clocks).ok()?
                    }
                }
            }
        } else {
            let mut compared = Comparison::default();
            if before != after {
                compared.observe_positional_bytes("", before.as_bytes(), after.as_bytes());
                compared.evaluated.insert("builtin.identity".into());
                compared.inferences.record("builtin.identity", "");
            }
            compared
        };
        if !compared.passed() {
            return None;
        }
        compared.scope_identity_positions(&[
            "http.request.uri",
            &self.authority,
            source.structure["method"].as_str()?,
            &position,
        ]);
        compared.scope_observations(&position);
        compared
            .inferences
            .scope(Some("http"), Some(&position), None);
        Some(compared)
    }
}

fn query_parameter<'a>(source: &'a ProjectedMessage, slot: &str) -> Option<(&'a str, usize)> {
    let index: usize = slot.strip_prefix(QUERY)?.parse().ok()?;
    let query = source.structure["uri"]["query"].as_array()?;
    let name = query.get(index)?["name"].as_str()?;
    let occurrence = query[..index]
        .iter()
        .filter(|part| part["name"].as_str() == Some(name))
        .count();
    Some((name, occurrence))
}
