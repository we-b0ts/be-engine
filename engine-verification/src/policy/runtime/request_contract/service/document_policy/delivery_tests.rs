use super::*;
use crate::replay::policy::ValueRuleHost;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::{borrow::Cow, collections::BTreeMap};
use traffic_contract::{identity::IdentityPair, time::ClockPair};
use traffic_policy_value::PreparedMessage;
use traffic_protocol::message::{ProjectedMessage, ProjectedValue, ProtocolMessage};

fn owner() -> RequestContracts {
    let configured = crate::policy::parse_and_compile_policy(
        r#"
format: traffic-policy/v3
json:
  fields:
    /session_id: {kind: identity, formats: [{prefix: id-, hex: 4}]}
    /created_at: {kind: time, formats: [unix_seconds]}
    /link:
      kind: template
      formats:
        - template: 'wss://example.test/session/{session_id}'
          fields:
            session_id: {prefix: id-, hex: 4}
    /url: {kind: url, formats: [url]}
    /pattern_link:
      kind: identity
      patterns: 'wss://example[.]test/session/(?P<session_id>id-[a-f0-9]{4})[?]ticket=[a-z]+'
    /pattern_whole:
      kind: identity
      patterns: 'https://example[.]test/(?P<artifact>[a-z]+)'
"#,
    )
    .unwrap();
    let mut owner = RequestContracts::default();
    owner
        .configure_compiled(Some(Arc::new(configured)))
        .unwrap();
    owner.configure_session_identities("session", 4096).unwrap();
    owner
}

struct Body(&'static [u8]);

impl ProtocolMessage for Body {
    fn project(&self) -> Result<ProjectedMessage> {
        Ok(ProjectedMessage {
            structure: Value::Null,
            values: BTreeMap::from([("payload".into(), ProjectedValue::bytes(self.0))]),
        })
    }

    fn locate(&self, _: &Value) -> Result<Vec<String>> {
        Ok(vec!["payload".into()])
    }

    fn evidence(&self, _: &Value) -> Result<Value> {
        Ok(Value::Null)
    }
}

fn clock(target: i64) -> AnchorClocks {
    let observation: ClockPair = ClockPair {
        source: DateTime::<Utc>::from_timestamp(1000, 0),
        target: DateTime::<Utc>::from_timestamp(target, 0),
    };
    AnchorClocks {
        observation: Some(observation),
        ..Default::default()
    }
}

fn prepare(owner: &RequestContracts, body: &'static [u8]) -> PreparedMessage {
    let mut message = crate::value_extensions::prepare_message_with_policy(
        &Body(body),
        &[],
        owner.document_policy(clock(1000)),
    )
    .unwrap();
    message.prepare_delivery().unwrap();
    message
}

#[test]
fn source_coverage_skips_exact_delivery_positions_and_keeps_value_changes() {
    let mut configured = crate::policy::parse_and_compile_policy(
        r#"
format: traffic-policy/v3
json:
  fields:
    /session_id: {kind: identity, formats: [{prefix: id-, hex: 4}]}
    /required: {kind: exact}
"#,
    )
    .unwrap();
    configured
        .global_json
        .as_mut()
        .unwrap()
        .enable_positional_identities();
    let mut owner = RequestContracts::default();
    owner
        .configure_compiled(Some(Arc::new(configured)))
        .unwrap();
    let original = br#"{ "required": "kept", "session_id": "id-aaaa", "value": 42 }"#;
    let message = prepare(&owner, original);
    let render = |message: &PreparedMessage, new_id: Option<&str>| {
        message
            .render_delivery_with_prepared_documents(
                clock(1000),
                owner.metadata(),
                &Default::default(),
                &BTreeMap::new(),
                |_| Ok(vec![]),
                |_, delivered, _| {
                    if let Some(new_id) = new_id {
                        delivered.to_mut()["session_id"] = json!(new_id);
                    }
                    Ok(())
                },
            )
            .unwrap()
    };

    let regular = render(&message, None);
    assert!(
        regular
            .comparison
            .identity_pairs()
            .iter()
            .any(|pair| pair.position.is_some())
    );
    let message = message.with_unchanged_delivery_coverage(true);
    let unchanged = render(&message, None);
    assert_eq!(unchanged.values["payload"].as_ref(), original);
    assert_eq!(unchanged.comparison.evaluated, regular.comparison.evaluated);
    assert!(
        unchanged
            .comparison
            .identity_pairs()
            .iter()
            .all(|pair| pair.position.is_none())
    );
    assert_eq!(
        unchanged.comparison.dependency_delivery_identity_pairs(),
        regular.comparison.dependency_delivery_identity_pairs()
    );

    let changed = render(&message, Some("id-bbbb"));
    assert_eq!(
        serde_json::from_slice::<Value>(&changed.values["payload"]).unwrap()["session_id"],
        "id-bbbb"
    );
    assert!(
        changed
            .comparison
            .dependency_delivery_identity_pairs()
            .iter()
            .any(|pair| pair.source == r#""id-aaaa""# && pair.target == r#""id-bbbb""#)
    );
}

#[test]
fn prefetched_identity_and_template_match_live_delivery() {
    let owner = owner();
    commit_identity(&owner, "id-aaaa", "id-bbbb");
    let message = prepare(
        &owner,
        br#"{ "session_id": "id-aaaa", "link": "wss://example.test/session/id-aaaa" }"#,
    );
    let mut source_comparison = message.compare_source(clock(1000), owner.metadata());
    let prefetched = message
        .prefetch_delivery(
            "session",
            clock(1000),
            owner.metadata(),
            &mut source_comparison,
        )
        .unwrap()
        .unwrap();
    assert!(prefetched.guards.iter().all(|guard| guard.is_current()));
    let prefetched = prefetched.rendered;
    let live = message
        .render_delivery_with_prepared_documents(
            clock(2000),
            owner.metadata(),
            &Default::default(),
            &BTreeMap::new(),
            |_| Ok(vec![]),
            |source, delivered, preparation| {
                assert!(matches!(delivered, Cow::Borrowed(_)));
                assert!(
                    preparation
                        .unwrap()
                        .apply("session", source, delivered, clock(2000))?
                );
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(prefetched.values, live.values);
    assert_eq!(
        serde_json::from_slice::<Value>(&prefetched.values["payload"]).unwrap(),
        json!({"session_id":"id-bbbb", "link":"wss://example.test/session/id-bbbb"})
    );
    assert_eq!(
        prefetched.comparison.identity_pairs(),
        live.comparison.identity_pairs()
    );
    assert_eq!(prefetched.comparison.evaluated, live.comparison.evaluated);
}

fn commit_identity(owner: &RequestContracts, source: &str, target: &str) {
    let decision = owner
        .preview_run_identity_pairs(
            "session",
            &[IdentityPair {
                position: None,
                source: json!(source).to_string(),
                target: json!(target).to_string(),
            }],
        )
        .unwrap();
    owner.commit_identity(decision).unwrap();
}

#[test]
fn prefetched_pattern_delivery_reuses_whole_values_and_named_captures() {
    let owner = owner();
    commit_identity(&owner, "id-aaaa", "id-bbbb");
    commit_identity(
        &owner,
        "https://example.test/source",
        "https://example.test/target",
    );
    let source_link = "wss://example.test/session/id-aaaa?ticket=old";
    let target_link = "wss://example.test/session/id-bbbb?ticket=old";
    let message = prepare(
        &owner,
        br#"{ "pattern_link": "wss://example.test/session/id-aaaa?ticket=old", "pattern_whole": "https://example.test/source" }"#,
    );
    let mut comparison = message.compare_source(clock(1000), owner.metadata());
    assert!(comparison.passed(), "{:?}", comparison.differences);
    let prefetched = message
        .prefetch_delivery("session", clock(1000), owner.metadata(), &mut comparison)
        .unwrap()
        .unwrap();
    assert!(prefetched.guards.iter().all(|guard| guard.is_current()));
    assert_eq!(
        serde_json::from_slice::<Value>(&prefetched.rendered.values["payload"]).unwrap(),
        json!({"pattern_link": target_link, "pattern_whole": "https://example.test/target"}),
    );
    assert!(
        !owner
            .knows_identity_value("session", &json!(source_link), &json!(target_link))
            .unwrap()
    );
    let observed = prefetched.rendered.comparison.identity_pairs();
    for (source, target) in [(source_link, target_link), ("source", "target")] {
        let source = json!(source).to_string();
        let target = json!(target).to_string();
        assert!(
            observed
                .iter()
                .any(|pair| pair.source == source && pair.target == target)
        );
    }
}

#[test]
fn pattern_delivery_uses_the_complete_identity_bound() {
    let owner = owner();
    let source_id = format!("https://example.test/{}", "a".repeat(2048));
    let target_id = format!("https://example.test/{}", "b".repeat(2048));
    commit_identity(&owner, &source_id, &target_id);
    let source = json!({"pattern_whole": source_id});
    let mut delivered = source.clone();
    owner
        .translate_global_identity_logical("session", &source, &mut delivered)
        .unwrap();
    assert_eq!(delivered, json!({"pattern_whole": target_id}));
}

#[test]
fn unrelated_identity_commits_keep_prefetched_template_current() {
    let owner = owner();
    let original = br#"{ "session_id":"id-aaaa", "link":"wss://example.test/session/id-bbbb" }"#;
    let message = prepare(&owner, original);
    let mut source_comparison = message.compare_source(clock(1000), owner.metadata());
    let evaluated = source_comparison.evaluated.clone();
    let prefetched = message
        .prefetch_delivery(
            "session",
            clock(1000),
            owner.metadata(),
            &mut source_comparison,
        )
        .unwrap()
        .unwrap();
    assert_eq!(prefetched.rendered.values["payload"].as_ref(), original);
    assert_eq!(prefetched.rendered.comparison.evaluated, evaluated);
    assert!(source_comparison.evaluated.is_empty());
    assert_eq!(prefetched.guards.len(), 1);
    let guard = &prefetched.guards[0];
    assert!(guard.is_current());
    commit_identity(&owner, "id-cccc", "id-dddd");
    assert!(guard.is_current());
    commit_identity(&owner, "id-bbbb", "id-eeee");
    assert!(!guard.is_current());
}

#[test]
fn prefetch_defers_clock_sensitive_document_rules() {
    let owner = owner();
    for body in [
        br#"{"created_at":1010}"#.as_slice(),
        br#"{"url":"https://example.test/path?created_at=1010"}"#.as_slice(),
    ] {
        let message = prepare(&owner, body);
        let mut comparison = message.compare_source(clock(1000), owner.metadata());
        assert!(comparison.passed(), "{:?}", comparison.differences);
        assert!(
            message
                .prefetch_delivery("session", clock(1000), owner.metadata(), &mut comparison)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn prepared_json_reuses_native_matches_with_the_same_comparison_results() {
    let document = GlobalDocumentPolicy::new(owner(), clock(1000));
    let source = serde_json::from_value(json!({
        "session_id": "id-aaaa",
        "created_at": 1010,
        "link": "wss://example.test/session/id-aaaa",
        "url": "https://example.test/path?session_id=id-aaaa"
    }))
    .unwrap();
    let projection = LogicalProjection::new(&source).unwrap();
    let scanned = document.prepare_projected_source(&projection).unwrap();
    let matched = document.prepare_json_source(&projection).unwrap();
    assert_eq!(scanned.paths, matched.paths);
    let scanned = scanned.comparison.unwrap();
    let matched = matched.comparison.unwrap();
    assert_eq!(scanned.clock_independent(), matched.clock_independent());
    for (link, passes) in [
        ("wss://example.test/session/id-bbbb", true),
        ("wss://example.test/session/corrupt", false),
    ] {
        let target = serde_json::from_value(json!({
            "session_id": "id-bbbb",
            "created_at": 2010,
            "link": link,
            "url": "https://example.test/path?session_id=id-bbbb"
        }))
        .unwrap();
        let expected = scanned
            .compare_projected(&projection, &target, &[], clock(2000))
            .unwrap();
        let actual = matched
            .compare_projected(&projection, &target, &[], clock(2000))
            .unwrap();
        assert_eq!(actual.passed(), passes, "{:?}", actual.differences);
        assert_eq!(
            serde_json::to_value(&actual).unwrap(),
            serde_json::to_value(&expected).unwrap()
        );
        assert_eq!(actual.identity_pairs(), expected.identity_pairs());
    }
}

impl traffic_protocol::message::MessageEncoder for Body {
    fn encode(&self, values: &BTreeMap<String, bytes::Bytes>) -> Result<bytes::Bytes> {
        Ok(values["payload"].clone())
    }
}

#[test]
fn empty_session_policy_skips_response_rules_but_retains_request_comparison() -> Result<()> {
    let mut strict = RequestContracts::default();
    strict.configure_compiled(Some(Arc::new(crate::policy::parse_and_compile_policy(
        "format: traffic-policy/v3\n",
    )?)))?;
    strict.configure_pre_match(true);
    strict.configure_session_identities("session", 4096)?;
    for protocol in ["mysql", "redis", "http"] {
        assert!(strict.can_skip_response_rules(protocol));
        assert!(!owner().can_skip_response_rules(protocol));
    }
    let source = Body(br#"{"id":"abc","n":1}"#);
    let prepared = crate::value_extensions::prepare_message_with_policy(
        &source,
        &[],
        strict.native_request_document_policy("redis", Some(&source), clock(1000)),
    )?;
    assert!(
        prepared
            .compare(
                &Body(br#"{"n":1, "id":"abc"}"#),
                clock(1000),
                strict.metadata()
            )?
            .passed()
    );
    assert!(
        !prepared
            .compare(
                &Body(br#"{"n":1, "id":"xyz"}"#),
                clock(1000),
                strict.metadata()
            )?
            .passed()
    );
    Ok(())
}

#[test]
fn session_delivery_omits_only_unselected_scalar_positions() -> Result<()> {
    let mut owner = owner();
    let mut policy = crate::policy::parse_and_compile_policy(
        "format: traffic-policy/v3\njson:\n  fields:\n    /created_at: {kind: time, formats: [unix_seconds]}\n",
    )?;
    policy
        .global_json
        .as_mut()
        .unwrap()
        .enable_positional_identities();
    owner.configure_compiled(Some(Arc::new(policy)))?;
    let source = Body(b"untouched");
    for session in [false, true] {
        let message = PreparedMessage::compile_response(
            &source,
            &[],
            owner.document_policy(clock(1000)),
            crate::value_extensions::codecs(),
            session,
        )?;
        assert_eq!(message.has_bound_values(), !session);
        let rendered = message.render_native_delivery(
            clock(2000),
            &owner,
            "session",
            &Default::default(),
            &BTreeMap::new(),
        )?;
        assert_eq!(rendered.values["payload"], "untouched");
        assert!(
            rendered
                .comparison
                .dependency_delivery_identity_pairs()
                .is_empty()
        );
    }
    Ok(())
}

#[test]
fn generated_times_keep_wire_bytes_and_evidence_with_and_without_ids() -> Result<()> {
    let owner = owner();
    commit_identity(&owner, "id-aaaa", "id-bbbb");
    for body in [
        Body(br#"{ "created_at": 1000, "keep": [42, "same"] }"#),
        Body(br#"{ "created_at": 1000, "session_id": "id-aaaa" }"#),
    ] {
        let mut message = PreparedMessage::compile_response(
            &body,
            &[],
            owner.document_policy(clock(1000)),
            crate::value_extensions::codecs(),
            true,
        )?;
        for prefetch in [false, true] {
            if prefetch {
                message.prepare_delivery()?;
            }
            let clocks = clock(2000);
            let rendered = message.render_native_delivery(
                clocks,
                &owner,
                "session",
                &Default::default(),
                &BTreeMap::new(),
            )?;
            let reference = message.render_delivery_with_lazy_documents(
                clocks,
                owner.metadata(),
                &Default::default(),
                &BTreeMap::new(),
                |_| Ok(Vec::new()),
                |source, delivered| {
                    owner.translate_delivery_document("session", source, delivered, clocks)
                },
            )?;
            assert_eq!(rendered.values, reference.values);
            let result: Value = serde_json::from_slice(&rendered.values["payload"])?;
            assert_eq!(result["created_at"], 2000);
            if let Some(id) = result.get("session_id") {
                assert_eq!(id, "id-bbbb");
            }
            assert_eq!(rendered.comparison.time_validations["global.json"], 1);
            assert_eq!(
                serde_json::to_value(&rendered.comparison)?,
                serde_json::to_value(&reference.comparison)?
            );
            assert_eq!(
                rendered.comparison.dependency_delivery_identity_pairs(),
                reference.comparison.dependency_delivery_identity_pairs()
            );
        }
    }
    Ok(())
}

#[test]
fn ordinary_string_clock_is_delivered_without_rebasing() -> Result<()> {
    let owner = owner();
    let source = Body(b"2026-12-10T00:00:00Z");
    let message = PreparedMessage::compile_response(
        &source,
        &[],
        owner.document_policy(clock(1000)),
        crate::value_extensions::codecs(),
        true,
    )?;
    let preflight = message.compare_source_coverage(clock(1000), owner.metadata());
    assert!(!preflight.evaluated.contains("builtin.time"));
    let rendered = message.render_native_delivery(
        clock(2000),
        &owner,
        "session",
        &Default::default(),
        &BTreeMap::new(),
    )?;
    assert_eq!(rendered.values["payload"].as_ref(), source.0);
    assert_eq!(rendered.comparison.evaluated, preflight.evaluated);
    assert!(rendered.comparison.time_validations.is_empty());
    assert!(rendered.comparison.inferences.is_empty());
    Ok(())
}

fn reference_owner() -> RequestContracts {
    let mut policy = crate::policy::parse_and_compile_policy(
        r#"
format: traffic-policy/v3
json:
  fields:
    /keep: {kind: exact}
    /when: {kind: time, formats: [unix_seconds]}
"#,
    )
    .unwrap();
    policy
        .global_json
        .as_mut()
        .unwrap()
        .enable_positional_identities();
    let mut owner = RequestContracts::default();
    owner.configure_compiled(Some(Arc::new(policy))).unwrap();
    owner.configure_session_identities("session", 4096).unwrap();
    owner
}

#[test]
fn committed_json_references_follow_writes_after_source_preparation() -> Result<()> {
    let owner = reference_owner();
    let source = br#"{ "a/b":[{"~x":"123"}], "keep":"123", "text":"prefix-123", "number":123 }"#;
    let message = prepare(&owner, source).with_unchanged_delivery_coverage(true);
    let mut coverage = message.compare_source_coverage(clock(1000), owner.metadata());
    assert!(coverage.passed());
    let early = message
        .prefetch_delivery("session", clock(1000), owner.metadata(), &mut coverage)?
        .unwrap();
    assert!(early.guards.iter().all(|guard| guard.is_current()));
    let decision = owner.preview_run_identity_pairs(
        "session",
        &[IdentityPair {
            source: json!("123").to_string(),
            target: json!("4567").to_string(),
            position: None,
        }],
    )?;
    let deliver = || {
        message.render_native_delivery(
            clock(1000),
            &owner,
            "session",
            &Default::default(),
            &Default::default(),
        )
    };
    assert_eq!(deliver()?.values["payload"].as_ref(), source);
    owner.commit_identity(decision)?;
    assert!(early.guards.iter().any(|guard| !guard.is_current()));
    assert!(
        message
            .compare_source_coverage(clock(1000), owner.metadata())
            .passed()
    );
    let expected = br#"{ "a/b":[{"~x":"4567"}], "keep":"123", "text":"prefix-123", "number":123 }"#;
    assert_eq!(deliver()?.values["payload"].as_ref(), expected);
    let mut coverage = message.compare_source_coverage(clock(1000), owner.metadata());
    let late = message
        .prefetch_delivery("session", clock(1000), owner.metadata(), &mut coverage)?
        .unwrap();
    assert_eq!(late.rendered.values["payload"].as_ref(), expected);
    assert!(
        message
            .compare(&Body(expected), clock(1000), owner.metadata())?
            .passed()
    );
    assert!(
        !message
            .compare(&Body(source), clock(1000), owner.metadata())?
            .passed()
    );
    let invalid = br#"{ "a/b":[{"~x":"4567"}], "keep":"4567", "text":"prefix-123", "number":123 }"#;
    assert!(
        !message
            .compare(&Body(invalid), clock(1000), owner.metadata())?
            .passed()
    );
    Ok(())
}

#[test]
fn json_references_check_both_directions_without_promoting_positions() -> Result<()> {
    let owner = reference_owner();
    let compare = |source, target| -> Result<bool> {
        Ok(prepare(&owner, source)
            .compare(&Body(target), clock(1000), owner.metadata())?
            .passed())
    };
    let before = br#"{"ref":"old"}"#;
    let after = br#"{"ref":"new"}"#;
    assert!(compare(before, after)?);
    commit_identity(&owner, "old", "new");
    assert!(compare(before, after)?);
    assert!(!compare(before, br#"{"ref":"wrong"}"#)?);
    assert!(!compare(br#"{"ref":"other"}"#, after)?);
    assert!(compare(br#"{"ref":"unknown"}"#, br#"{"ref":"other"}"#)?);
    assert!(compare(br#"{"keep":"old"}"#, br#"{"keep":"old"}"#)?);
    let decision = owner.preview_run_identity_pairs(
        "session",
        &[IdentityPair {
            source: "123".into(),
            target: "456".into(),
            position: None,
        }],
    )?;
    owner.commit_identity(decision)?;
    let mixed = prepare(&owner, br#"{"ref":123,"when":1000,"literal":"123"}"#)
        .with_unchanged_delivery_coverage(true);
    let delivery = mixed.render_native_delivery(
        clock(2000),
        &owner,
        "session",
        &Default::default(),
        &Default::default(),
    )?;
    assert_eq!(
        serde_json::from_slice::<Value>(&delivery.values["payload"])?,
        json!({"ref":456,"when":2000,"literal":"123"})
    );
    Ok(())
}

#[test]
fn json_keys_and_links_only_follow_committed_identities() -> Result<()> {
    let owner = reference_owner();
    let compare = |source, target| -> Result<bool> {
        Ok(prepare(&owner, source)
            .compare(&Body(target), clock(1000), owner.metadata())?
            .passed())
    };
    let source = br#"{"items":{"before":{"n":1},"stable":2}}"#;
    let target = br#"{"items":{"after":{"n":1},"stable":2}}"#;
    assert!(!compare(source, target)?);
    commit_identity(&owner, "before", "after");
    assert!(compare(source, target)?);
    assert!(!compare(source, source)?);
    assert!(!compare(
        source,
        br#"{"items":{"after":{"n":2},"stable":2}}"#
    )?);
    assert!(!compare(
        source,
        br#"{"items":{"after":{"n":1},"stable":2,"extra":3}}"#
    )?);
    assert!(!compare(br#"{"before":1,"after":1}"#, br#"{"after":1}"#)?);
    commit_identity(
        &owner,
        "0b7b82a1-f402-45c1-9530-889ea5fa523e",
        "0b7b82a1-f402-45c1-9530-889ea5fa523f",
    );
    let link =
        br#"{"outer":{"link":"https://example.test/path/0b7b82a1-f402-45c1-9530-889ea5fa523e"}}"#;
    assert!(compare(
        link,
        br#"{"outer":{"link":"https://example.test/path/0b7b82a1-f402-45c1-9530-889ea5fa523f"}}"#
    )?);
    assert!(!compare(
        link,
        br#"{"outer":{"link":"https://example.test/other/0b7b82a1-f402-45c1-9530-889ea5fa523f"}}"#
    )?);
    assert!(!compare(link, link)?);
    assert!(!compare(
        link,
        br#"{"outer":{"link":"https://example.test/path/0b7b82a1-f402-45c1-9530-889ea5fa5230"}}"#
    )?);
    let key = br#"{"event:0b7b82a1-f402-45c1-9530-889ea5fa523e":true}"#;
    assert!(compare(
        key,
        br#"{"event:0b7b82a1-f402-45c1-9530-889ea5fa523f":true}"#
    )?);
    assert!(!compare(
        key,
        br#"{"other:0b7b82a1-f402-45c1-9530-889ea5fa523f":true}"#
    )?);
    assert!(!compare(
        key,
        br#"{"event:0b7b82a1-f402-45c1-9530-889ea5fa523f":false}"#
    )?);
    assert!(!compare(
        key,
        br#"{"event:0b7b82a1-f402-45c1-9530-889ea5fa5230":true}"#
    )?);
    assert!(!compare(
        br#"{"keep":"event:0b7b82a1-f402-45c1-9530-889ea5fa523e"}"#,
        br#"{"keep":"event:0b7b82a1-f402-45c1-9530-889ea5fa523f"}"#
    )?);
    commit_identity(&owner, r#"escaped/""#, "slash/~");
    assert!(compare(br#"{"escaped/\"":true}"#, br#"{"slash/~":true}"#)?);
    Ok(())
}
