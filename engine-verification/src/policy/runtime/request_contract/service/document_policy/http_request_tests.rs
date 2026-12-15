use std::sync::Arc;

use bytes::Bytes;
use serde_json::json;
use traffic_contract::time::ClockPair;
use traffic_policy_value::host::ValueRuleHost;
use traffic_protocol::message::ProtocolMessage;
use traffic_protocol_http::{
    headers::deferred_request_header_name,
    message::{
        RequestMessage, align_managed_request, managed_request_candidate_structure,
        request_integrity,
    },
};

use super::*;

fn prepared(
    source: &RequestMessage,
    owner: &RequestContracts,
    clocks: AnchorClocks,
) -> traffic_policy_value::PreparedMessage {
    crate::value_extensions::prepare_message_with_policy(
        source,
        &[],
        owner.managed_http_request_document_policy(clocks),
    )
    .unwrap()
    .with_deferred_request_headers(
        managed_request_candidate_structure,
        deferred_request_header_name,
    )
    .with_request_location_alignment(align_managed_request)
    .with_request_integrity(request_integrity)
}

fn request(body: impl Into<Bytes>) -> RequestMessage {
    RequestMessage {
        method: "POST".into(),
        uri: "/api-call?a=1&b=2".into(),
        headers: Default::default(),
        body: body.into(),
        observation: None,
    }
}

fn owner() -> RequestContracts {
    let mut policy = crate::policy::parse_and_compile_policy(
        "format: traffic-policy/v3\njson:\n  fields:\n    /fixed: {kind: exact}\n",
    )
    .unwrap();
    policy
        .global_json
        .as_mut()
        .unwrap()
        .enable_positional_identities();
    let mut owner = RequestContracts::default();
    owner.configure_compiled(Some(Arc::new(policy))).unwrap();
    owner
}

#[test]
fn source_coverage_keeps_rule_results_and_skips_implicit_identity_anchors() {
    let owner = owner();
    let clocks = AnchorClocks::default();
    let source = request(r#"{"fixed":"required","local":"unselected"}"#);
    let message = prepared(&source, &owner, clocks);
    let observed = message.compare(&source, clocks, owner.metadata()).unwrap();
    let coverage = message.compare_source_coverage(clocks, owner.metadata());
    assert!(observed.passed() && coverage.passed());
    assert_eq!(observed.evaluated, coverage.evaluated);
    assert!(!observed.identity_pairs().is_empty());
    assert!(coverage.identity_pairs().is_empty());
}

#[test]
fn managed_http_body_requires_exact_time_and_ids_even_with_deferred_headers() {
    let mut owner = RequestContracts::default();
    owner
        .configure_compiled(Some(Arc::new(
            crate::policy::parse_and_compile_policy("format: traffic-policy/v3\n").unwrap(),
        )))
        .unwrap();
    let clocks = AnchorClocks {
        dependency: ClockPair {
            source: Some("2026-11-28T00:00:00Z".parse().unwrap()),
            target: Some("2026-11-28T01:00:00Z".parse().unwrap()),
        },
        ..Default::default()
    };
    let source = request(r#"{"localIp":"192.0.2.1","fixed":"kept","at":"2026-11-28T00:00:01Z"}"#);
    let mut target =
        request(r#"{"localIp":"192.0.2.2","fixed":"kept","at":"2026-11-28T01:00:01Z"}"#);
    target.uri = "/api-call?b=2&a=1".into();
    target
        .headers
        .insert("x-new".into(), vec!["ignored on admission".into()]);
    let prepared = prepared(&source, &owner, clocks);
    let comparison = prepared.compare(&target, clocks, owner.metadata()).unwrap();
    assert!(!comparison.passed());
    assert_eq!(comparison.differences.len(), 1);
    assert!(
        comparison.differences[0].pointer.ends_with("/localIp"),
        "{:?}",
        comparison.differences
    );
    assert!(comparison.identity_pairs().is_empty());
    assert!(comparison.inferences.is_empty());
    target.body = source.body.clone();
    let exact = prepared.compare(&target, clocks, owner.metadata()).unwrap();
    assert!(exact.passed());
    assert_eq!(exact.deferred_http_request_headers, ["x-new"]);
}

#[test]
fn managed_http_body_preserves_presence_exact_rules_and_raw_payloads() {
    let owner = owner();
    let clocks = AnchorClocks::default();
    let source = request(json!({"name":"abc","fixed":"kept"}).to_string());
    let compiled = prepared(&source, &owner, clocks);
    for actual in [
        json!({"name":null,"fixed":"kept"}),
        json!({"name":"","fixed":"kept"}),
        json!({"fixed":"kept"}),
        json!({"name":"abc","fixed":"changed"}),
        json!(["abc", "kept"]),
    ] {
        let target = request(actual.to_string());
        assert!(
            !compiled
                .compare(&target, clocks, owner.metadata())
                .unwrap()
                .passed(),
            "{actual}"
        );
    }
    for (left, right) in [
        ("plain text".as_bytes(), "other text".as_bytes()),
        (b"\xff\x00\x80".as_slice(), b"\xff\x10\x80".as_slice()),
    ] {
        let source = request(Bytes::copy_from_slice(left));
        let target = request(Bytes::copy_from_slice(right));
        let compiled = prepared(&source, &owner, clocks);
        assert!(
            !compiled
                .compare(&target, clocks, owner.metadata())
                .unwrap()
                .passed()
        );
    }
}

#[test]
fn managed_http_body_positions_keep_dependency_authority_and_method() {
    let owner = owner();
    let clocks = AnchorClocks::default();
    let position = |authority: &str, method: &str, uri: &str| {
        let mut source = request(r#"{"name":"source"}"#);
        let mut target = request(r#"{"name":"target"}"#);
        for message in [&mut source, &mut target] {
            message.method = method.into();
            message.uri = uri.into();
        }
        let comparison = prepared(&source, &owner, clocks)
            .with_position_scope(source.position_operation(), authority.into())
            .compare(&target, clocks, owner.metadata())
            .unwrap();
        assert!(comparison.passed());
        comparison.identity_pairs()[0].position.clone().unwrap()
    };
    let baseline = position("[dependency.test]:443", "POST", "/id/a");
    assert_eq!(baseline, position("[dependency.test]:443", "POST", "/id/b"));
    assert_ne!(baseline, position("[dependency.test]:444", "POST", "/id/a"));
    assert_ne!(baseline, position("[dependency.test]:443", "PUT", "/id/a"));
}

#[test]
fn managed_http_integrity_preserves_signed_payloads_and_fields() {
    let owner = owner();
    let clocks = AnchorClocks::default();
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential=example/20261128/r/s/aws4_request, SignedHeaders=host;x-amz-date;x-client, Signature={}",
        "a".repeat(64),
    );
    for (uri, header, value) in [
        ("/api-call?a=1&b=2", "content-digest", "sha-256=:abc:"),
        ("/api-call?a=1&b=2", "signature-input", "sig1=(\"@query\")"),
        ("/api-call?a=1&b=2", "authorization", authorization.as_str()),
        (
            "/api-call?%58-Amz-Signature=abc&X-Amz-SignedHeaders=x-client",
            "x-client",
            "same",
        ),
    ] {
        let mut source = request(r#"{"id":"source"}"#);
        source.uri = uri.into();
        source.headers.insert(header.into(), vec![value.into()]);
        source
            .headers
            .insert("x-client".into(), vec!["same".into()]);
        let compiled = prepared(&source, &owner, clocks);
        let mut target = request(r#"{"id":"target"}"#);
        target.uri = uri.into();
        target.headers = source.headers.clone();
        let compared = compiled.compare(&target, clocks, owner.metadata()).unwrap();
        assert_eq!(compared.differences[0].pointer, "/body");
        assert!(compared.deferred_http_request_headers.is_empty());

        target.body = source.body.clone();
        target.headers.get_mut(header).unwrap()[0].push_str("-changed");
        assert!(
            !compiled
                .compare(&target, clocks, owner.metadata())
                .unwrap()
                .passed(),
            "{header}"
        );
    }
}

#[test]
fn managed_http_signature_prevents_query_reordering_and_signed_header_deferral() {
    let owner = owner();
    let clocks = AnchorClocks::default();
    let mut source = request(r#"{"id":"source"}"#);
    source.uri = "/api-call?a=1&b=1".into();
    source.headers.insert("authorization".into(), vec![format!(
        "AWS4-HMAC-SHA256 Credential=example/20261128/r/s/aws4_request, SignedHeaders=host;x-amz-date;x-client, Signature={}",
        "a".repeat(64),
    )]);
    source
        .headers
        .insert("x-client".into(), vec!["same".into()]);
    let compiled = prepared(&source, &owner, clocks);
    let mut target = request(source.body.clone());
    target.headers = source.headers.clone();
    target.uri = "/api-call?b=1&a=1".into();
    let compared = compiled.compare(&target, clocks, owner.metadata()).unwrap();
    assert_eq!(compared.differences[0].pointer, "/uri");
    target.uri = source.uri.clone();
    target.headers.get_mut("x-client").unwrap()[0] = "different".into();
    assert!(
        !compiled
            .compare(&target, clocks, owner.metadata())
            .unwrap()
            .passed()
    );
}
