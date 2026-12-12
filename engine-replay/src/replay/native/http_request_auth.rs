//! Authenticated and inferred comparison for unresolved HTTP request values.
use std::sync::Arc;

use serde_json::Value;
use traffic_contract::compare::{AnchorClocks, Comparison};
use traffic_policy_value::{
    DocumentPolicy,
    auth::{Carrier, Matcher},
    formats::url::Document as UrlDocument,
    host::NativeRequestFallback,
};
use traffic_protocol::{connection::Endpoint, message::ProjectedMessage};
use traffic_protocol_http::{
    form,
    message::{has_presigned_query_marker, header_signature_covers_uri},
};

mod inferred_values;
use inferred_values::UriValues;

const AUTHORIZATION: &str = "/headers/authorization/0";
const QUERY: &str = "/uri/query/";
const PATH: &str = "/uri/path/";

pub(super) struct Fallback {
    matcher: Matcher,
    uri_values: Option<UriValues>,
    form_identities: Option<Arc<dyn DocumentPolicy>>,
}

impl NativeRequestFallback for Fallback {
    fn compare(
        &self,
        source: &ProjectedMessage,
        target: &ProjectedMessage,
        unmatched: &mut Vec<&str>,
        clocks: AnchorClocks,
    ) -> Comparison {
        let mut result = Comparison::default();
        if unmatched.contains(&"/body")
            && let Some(compared) = self.compare_form(source, target, clocks)
        {
            unmatched.retain(|location| *location != "/body");
            result.merge_and_validate(compared);
        }
        if source.structure["headers"]["authorization"].as_u64() == Some(1) {
            unmatched.retain(|location| {
                if *location != AUTHORIZATION {
                    return true;
                }
                let Some(compared) =
                    self.compare_slot(source, target, location, Carrier::Authorization, clocks)
                else {
                    return true;
                };
                result.merge_and_validate(compared);
                false
            });
        }

        let query_changed = unmatched.iter().any(|location| location.starts_with(QUERY));
        if !query_changed
            && (self.uri_values.is_none()
                || !unmatched.iter().any(|location| location.starts_with(PATH)))
        {
            return result;
        }
        if [source, target]
            .into_iter()
            .any(header_signature_covers_uri)
        {
            return result;
        }
        let query = query_changed
            .then(|| query_uri(source).zip(query_uri(target)))
            .flatten();
        let presigned = query
            .as_ref()
            .and_then(|(source_uri, _)| presigned_query(source_uri));
        if presigned == Some(true)
            || [source, target]
                .into_iter()
                .any(|message| has_presigned_query_marker(&message.structure))
        {
            // A presigned request covers the complete URI, including its other
            // query values. Interpret its signature fields as a single group.
            if presigned == Some(true)
                && let Some((source_uri, target_uri)) = query
                && let Some(mut compared) =
                    self.compare_values(&source_uri, &target_uri, Carrier::Value, clocks)
            {
                compared
                    .inferences
                    .scope(Some("http"), Some("/uri/query"), None);
                result.merge_and_validate(compared);
                unmatched.retain(|location| !location.starts_with(QUERY));
            }
            return result;
        }
        unmatched.retain(|location| {
            let query_slot = location.starts_with(QUERY);
            if !query_slot && !location.starts_with(PATH) {
                return true;
            }
            let authenticated = if query_slot && presigned == Some(false) {
                self.compare_slot(source, target, location, Carrier::QueryParameter, clocks)
            } else {
                None
            };
            let compared = authenticated.or_else(|| {
                self.uri_values.as_ref()?.compare(
                    source,
                    target,
                    location,
                    query_slot,
                    &self.matcher,
                    clocks,
                )
            });
            let Some(compared) = compared else {
                return true;
            };
            result.merge_and_validate(compared);
            false
        });
        result
    }
}

impl Fallback {
    pub(super) fn new(matcher: Matcher) -> Self {
        Self {
            matcher,
            uri_values: None,
            form_identities: None,
        }
    }

    pub(super) fn with_form_identities(mut self, policy: Option<Arc<dyn DocumentPolicy>>) -> Self {
        self.form_identities = policy;
        self
    }

    fn compare_form(
        &self,
        source: &ProjectedMessage,
        target: &ProjectedMessage,
        clocks: AnchorClocks,
    ) -> Option<Comparison> {
        let policy = self.form_identities.as_ref()?;
        let mut result = Comparison::default();
        let matched = form::matches_values(source, target, |field, before, after| {
            if let Some(matched) = policy.session_string_identity_match(before, after) {
                return matched;
            }
            let Some(compared) =
                policy.compare_declared_string_identity(field, before, after, clocks)
            else {
                return false;
            };
            result.merge_and_validate(compared);
            result.passed()
        });
        if !matched {
            return None;
        }
        result.scope_observations("/body");
        result.evaluated.insert("builtin.http.form_identity".into());
        Some(result)
    }

    pub(super) fn with_inferred_uri_values(
        mut self,
        endpoint: &Endpoint,
        policy: Option<Arc<dyn DocumentPolicy>>,
    ) -> Self {
        self.uri_values = Some(UriValues::new(endpoint, policy));
        self
    }

    fn compare_slot(
        &self,
        source: &ProjectedMessage,
        target: &ProjectedMessage,
        location: &str,
        carrier: Carrier,
        clocks: AnchorClocks,
    ) -> Option<Comparison> {
        let source = std::str::from_utf8(&source.values.get(location)?.bytes).ok()?;
        let target = std::str::from_utf8(&target.values.get(location)?.bytes).ok()?;
        let mut result = self.compare_values(source, target, carrier, clocks)?;
        result.scope_observations(location);
        result.inferences.scope(Some("http"), Some(location), None);
        Some(result)
    }

    fn compare_values(
        &self,
        source: &str,
        target: &str,
        carrier: Carrier,
        clocks: AnchorClocks,
    ) -> Option<Comparison> {
        let (rule, observed) = self
            .matcher
            .compare_with_rule(source, target, carrier, clocks)?;
        let mut result = Comparison::from_verified_scalar(rule, observed);
        if !result.passed() {
            return None;
        }
        result.inferences.record(rule, "");
        Some(result)
    }
}

fn presigned_query(uri: &str) -> Option<bool> {
    let absolute = if uri.starts_with('/') {
        format!("https://replay.invalid{uri}")
    } else {
        uri.to_owned()
    };
    // The existing URL codec rejects duplicate names after percent decoding.
    let query = UrlDocument::parse(&Value::String(absolute)).ok()?;
    Some(query.logical.get("X-Amz-Algorithm").is_some())
}

fn query_uri(message: &ProjectedMessage) -> Option<String> {
    let shape = message.structure.get("uri")?;
    let query = shape.get("query")?.as_array()?;
    if shape.get("absolute_path")?.as_bool() != Some(true) || query.len() > 64 {
        return None;
    }
    let mut uri = match (
        shape.get("scheme")?.as_str(),
        shape.get("authority")?.as_str(),
    ) {
        (None, None) => String::new(),
        (Some(scheme), Some(authority)) => format!("{scheme}://{authority}"),
        _ => return None,
    };
    for index in 0..shape.get("segments")?.as_u64()? {
        uri.push('/');
        uri.push_str(
            std::str::from_utf8(&message.values.get(&format!("/uri/path/{index}"))?.bytes).ok()?,
        );
    }
    uri.push('?');
    for (index, part) in query.iter().enumerate() {
        if index != 0 {
            uri.push('&');
        }
        uri.push_str(part.get("name")?.as_str()?);
        if part.get("has_equals")?.as_bool()? {
            uri.push('=');
            uri.push_str(
                std::str::from_utf8(&message.values.get(&format!("{QUERY}{index}"))?.bytes).ok()?,
            );
        }
    }
    Some(uri)
}

#[cfg(test)]
mod tests {
    use super::*;
    use traffic_contract::time::ClockPair;
    use traffic_policy_value::PreparedMessage;
    use traffic_protocol_http::headers::{
        deferred_request_header_name, request_structure_without_deferred_headers,
    };
    use traffic_protocol_http::message::RequestMessage;

    fn defer_headers(prepared: PreparedMessage) -> PreparedMessage {
        prepared.with_deferred_request_headers(
            request_structure_without_deferred_headers,
            deferred_request_header_name,
        )
    }

    fn clocks() -> AnchorClocks {
        AnchorClocks {
            dependency: ClockPair {
                source: Some("2026-11-26T01:00:00Z".parse().unwrap()),
                target: Some("2026-11-27T01:00:00Z".parse().unwrap()),
            },
            ..Default::default()
        }
    }

    #[test]
    fn managed_uri_guesses_require_the_same_method_path_and_query_shape() -> anyhow::Result<()> {
        use traffic_protocol_http::message::{
            align_managed_request, managed_request_candidate_structure,
        };

        let request = |method: &str, uri: &str| RequestMessage {
            observation: None,
            method: method.into(),
            uri: uri.into(),
            headers: Default::default(),
            body: bytes::Bytes::from_static(b"same body"),
        };
        let endpoint = Endpoint {
            host: "dependency.test".into(),
            port: 443,
        };
        let source = request("GET", "https://dependency.test/source/id?a=source&b=keep");
        let prepared = crate::value_extensions::prepare_message(&source, &[])?
            .with_deferred_request_headers(
                managed_request_candidate_structure,
                deferred_request_header_name,
            )
            .with_request_location_alignment(align_managed_request)
            .with_request_fallback(
                Fallback::new(Matcher::default()).with_inferred_uri_values(&endpoint, None),
            );
        let contracts = crate::value_extensions::strict_values();
        let compare =
            |request: &RequestMessage| prepared.compare(request, clocks(), contracts.metadata());
        let exact = compare(&source)?;
        assert!(exact.passed() && exact.inferences.is_empty());
        let changed = compare(&request(
            "GET",
            "https://dependency.test/target/id?b=keep&a=target",
        ))?;
        assert!(changed.passed(), "{:?}", changed.differences);
        assert_eq!(changed.identity_pairs().len(), 2);
        assert!(!changed.inferences.is_empty());
        for request in [
            request("POST", "https://dependency.test/target/id?b=keep&a=target"),
            request("GET", "https://other.test/target/id?b=keep&a=target"),
            request(
                "GET",
                "https://dependency.test:444/target/id?b=keep&a=target",
            ),
            request("GET", "https://dependency.test/target/?b=keep&a=target"),
            request("GET", "https://dependency.test/target/id?b=keep&c=target"),
            request(
                "GET",
                "https://dependency.test/target/id?b=keep&a=target&a=other",
            ),
            request(
                "GET",
                "https://dependency.test/target/id?b=keep&a=eyJabc.invalid.sig",
            ),
        ] {
            assert!(
                !compare(&request)?.passed(),
                "unexpected match for {}",
                request.uri
            );
        }
        Ok(())
    }

    #[test]
    fn presigned_request_compares_the_query_as_a_group() {
        let uri = |date: &str, signature: &str| {
            format!(
                "/bucket/object?partNumber=1&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date={date}T010000Z&X-Amz-Credential=access%2F{date}%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Expires=60&X-Amz-SignedHeaders=host&X-Amz-Signature={signature}"
            )
        };
        let request = |uri| RequestMessage {
            observation: None,
            method: "GET".into(),
            uri,
            headers: Default::default(),
            body: Default::default(),
        };
        let source = request(uri("20261126", &"a".repeat(64)));
        let prepared = crate::value_extensions::prepare_message(&source, &[])
            .unwrap()
            .with_request_fallback(Fallback::new(Matcher::default()));
        let contracts = crate::value_extensions::strict_values();
        let compare = |target: RequestMessage| {
            prepared
                .compare(&target, clocks(), contracts.metadata())
                .unwrap()
        };

        let target_uri = uri("20261127", &"b".repeat(64));
        let accepted = compare(request(target_uri.clone()));
        assert!(accepted.passed());
        assert_eq!(
            accepted.time_validations[traffic_policy_value::auth::SIGV4_RULE_ID],
            1
        );
        assert!(accepted.inferences.is_empty());

        let changed_query = compare(request(target_uri.replace("partNumber=1", "partNumber=2")));
        assert!(!changed_query.passed());

        let mut changed_body = request(target_uri);
        changed_body.body = bytes::Bytes::from_static(b"unexpected");
        let rejected = compare(changed_body);
        assert!(!rejected.passed());
        assert!(rejected.time_validations.is_empty());
        assert!(rejected.identity_pairs().is_empty());
    }

    #[test]
    fn deferred_headers_keep_other_request_facts_exact() -> anyhow::Result<()> {
        let request = || RequestMessage {
            observation: None,
            method: "POST".into(),
            uri: "/jobs?limit=1".into(),
            body: bytes::Bytes::from_static(b"payload"),
            headers: [
                ("host".into(), vec!["example.invalid".into()]),
                ("x-changed".into(), vec!["before".into()]),
                ("x-missing".into(), vec!["value".into()]),
                ("x-repeated".into(), vec!["one".into(), "two".into()]),
            ]
            .into(),
        };
        let changed = || {
            let mut actual = request();
            actual
                .headers
                .insert("x-added".into(), vec!["value".into()]);
            actual
                .headers
                .insert("x-changed".into(), vec!["after".into()]);
            actual.headers.remove("x-missing");
            actual.headers.get_mut("x-repeated").unwrap().pop();
            actual
        };
        let contracts = crate::value_extensions::strict_values();
        let strict = crate::value_extensions::prepare_message(&request(), &[])?;
        assert!(
            !strict
                .compare(&changed(), clocks(), contracts.metadata())?
                .passed()
        );
        let prepared = defer_headers(strict);
        let compare = |actual: RequestMessage| {
            prepared
                .compare(&actual, clocks(), contracts.metadata())
                .unwrap()
        };
        assert!(compare(request()).deferred_http_request_headers.is_empty());
        let accepted = compare(changed());
        assert!(accepted.passed());
        assert_eq!(
            accepted.deferred_http_request_headers,
            ["x-added", "x-changed", "x-missing", "x-repeated"]
        );
        let mut body = changed();
        body.body = bytes::Bytes::from_static(b"different payload");
        let mut method = changed();
        method.method = "PUT".into();
        let mut path = changed();
        path.uri = "/elsewhere?limit=1".into();
        let mut query = changed();
        query.uri = "/jobs?limit=2".into();
        let mut routing = changed();
        routing
            .headers
            .insert("host".into(), vec!["elsewhere.invalid".into()]);
        for mismatch in [body, method, path, query, routing] {
            let rejected = compare(mismatch);
            assert!(!rejected.passed());
            assert!(rejected.deferred_http_request_headers.is_empty());
        }
        Ok(())
    }

    #[test]
    fn managed_headers_reuse_default_ignores_without_relaxing_signed_values() -> anyhow::Result<()>
    {
        use traffic_protocol_http::{headers::ignored_by_default, message::request_integrity};

        let request = || RequestMessage {
            observation: None,
            method: "GET".into(),
            uri: "/issues/7".into(),
            headers: [
                ("user-agent".into(), vec!["source-sdk".into()]),
                ("x-business".into(), vec!["source".into()]),
            ]
            .into(),
            body: Default::default(),
        };
        let prepare = |request: &RequestMessage| -> anyhow::Result<_> {
            Ok(
                defer_headers(crate::value_extensions::prepare_message(request, &[])?)
                    .with_request_integrity(request_integrity)
                    .with_ignored_deferred_headers(ignored_by_default),
            )
        };
        let contracts = crate::value_extensions::strict_values();
        let source = request();
        let mut target = request();
        target.headers.remove("user-agent");
        target
            .headers
            .insert("x-business".into(), vec!["target".into()]);
        let comparison = prepare(&source)?.compare(&target, clocks(), contracts.metadata())?;
        assert!(comparison.passed());
        assert_eq!(comparison.deferred_http_request_headers, ["x-business"]);

        target
            .headers
            .insert("user-agent".into(), vec!["target-sdk".into()]);
        let comparison = prepare(&source)?.compare(&target, clocks(), contracts.metadata())?;
        assert!(comparison.passed());
        assert_eq!(comparison.deferred_http_request_headers, ["x-business"]);

        let signed_request = || {
            let mut request = request();
            request.headers.insert(
                "signature-input".into(),
                vec!["sig1=(\"user-agent\")".into()],
            );
            request
        };
        let source = signed_request();
        let mut target = signed_request();
        target
            .headers
            .insert("user-agent".into(), vec!["target-sdk".into()]);
        let comparison = prepare(&source)?.compare(&target, clocks(), contracts.metadata())?;
        assert!(!comparison.passed());
        assert!(comparison.deferred_http_request_headers.is_empty());
        Ok(())
    }

    #[test]
    fn jwt_fallback_pairs_header_and_query_without_accepting_ambiguous_carriers()
    -> anyhow::Result<()> {
        let policy = traffic_engine_policy::policy::parse_and_compile_policy(
            "format: traffic-policy/v3\nsignatures:\n  example: {kind: jwt, algorithm: HS256, infer: true, key: {kind: target_env, name: KEY}}\n",
        )?;
        let json = policy
            .global_json
            .expect("inferred signatures compile without JSON rules");
        json.signatures.prepare(std::path::Path::new("."), |_, _| {
            Ok((
                b"dummy test authentication key 32 bytes".to_vec(),
                Vec::new(),
            ))
        })?;
        let matcher = json.auth_matcher().unwrap();
        // Both fixtures have the same subject and scope. Their timestamps match the separate request clocks.
        const SOURCE: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ2ZXJpZmljYXRpb24tZml4dHVyZSIsInNjb3BlIjoicmVhZCIsImlhdCI6MTc5NTY1NDgwMCwiZXhwIjoxNzk1NjU0OTIwfQ.SPEEUZlJ87WXE9VP-JAkouZt4XaOT-8RFCsQFfA4DjI";
        const TARGET: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ2ZXJpZmljYXRpb24tZml4dHVyZSIsInNjb3BlIjoicmVhZCIsImlhdCI6MTc5NTc0MTIwMCwiZXhwIjoxNzk1NzQxMzIwfQ.t184B-rbGL3RlgB2xlOeiOW7xemNDtt8SqZ8g6FFCa8";
        let request = |token: &str, duplicate: bool| RequestMessage {
            observation: None,
            method: "GET".into(),
            uri: format!(
                "/download?credential={token}{}",
                if duplicate {
                    "&cred%65ntial=duplicate"
                } else {
                    ""
                }
            ),
            headers: [("authorization".into(), vec![format!("Bearer {token}")])].into(),
            body: Default::default(),
        };
        let contracts = crate::value_extensions::strict_values();
        for duplicate in [false, true] {
            let prepared =
                crate::value_extensions::prepare_message(&request(SOURCE, duplicate), &[])?
                    .with_request_fallback(Fallback::new(matcher.clone()));
            let result =
                prepared.compare(&request(TARGET, duplicate), clocks(), contracts.metadata())?;
            assert_eq!(result.passed(), !duplicate);
            assert_eq!(result.identity_pairs().len(), usize::from(!duplicate));
        }
        let prepared = defer_headers(
            crate::value_extensions::prepare_message(&request(SOURCE, false), &[])?
                .with_request_fallback(Fallback::new(matcher)),
        );
        let mut actual = request(TARGET, false);
        actual
            .headers
            .insert("x-added".into(), vec!["value".into()]);
        let compared = prepared.compare(&actual, clocks(), contracts.metadata())?;
        assert!(compared.passed());
        assert_eq!(compared.deferred_http_request_headers, ["x-added"]);
        assert_eq!(compared.identity_pairs().len(), 1);
        Ok(())
    }
}
