use super::*;
use crate::primary_protocol::assertion::*;

fn fixture() -> (tempfile::TempDir, LoadedReplayPolicy) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policy.yaml");
    std::fs::write(
        &path,
        r#"format: traffic-policy/v3
json:
  fields:
    /links/*: {kind: exact}
signatures:
  default: {kind: jwt, algorithm: HS256, key: {kind: target_env, name: SECRET_KEY}}
api:
  GET /example/*:
    response:
      json:
        /links/*: {kind: identity}
      headers:
        Location: {kind: identity}
"#,
    )
    .unwrap();
    let mut loaded = load_replay_policy(&path).unwrap();
    loaded.enable_positional_identities();
    let compiled = std::sync::Arc::make_mut(loaded.compiled.as_mut().unwrap());
    compiled.global_json.as_mut().unwrap().signatures =
        crate::policy::signatures::SignatureRegistry::for_test(
            compiled.signatures.clone(),
            std::collections::BTreeMap::from([("default".into(), b"fixture".to_vec())]),
        );
    (directory, loaded)
}

fn compare_response(
    loaded: &LoadedReplayPolicy,
    path: &str,
    before: (&[&str], Value),
    after: (&[&str], Value),
) -> ResponseAssertionCaseReport {
    let headers = |values: &[&str]| {
        if values.is_empty() {
            json!({})
        } else {
            json!({"Location": values})
        }
    };
    compare_response_at(
        loaded,
        path,
        (headers(before.0), before.1),
        (headers(after.0), after.1),
        ResponseExtent::Complete,
    )
}

fn compare_response_at(
    loaded: &LoadedReplayPolicy,
    path: &str,
    before: (Value, Value),
    after: (Value, Value),
    extent: ResponseExtent,
) -> ResponseAssertionCaseReport {
    let capture =
        |body: Value| json!({"encoding":"utf8","data":body.to_string(),"truncated":false});
    let expected = json!({"status":302,"timestamp":"1970-01-01T00:16:40Z","headers":before.0,"body":capture(before.1)});
    let actual = json!({"version":1,"status":302,"headers":after.0,"request_sent_at":"1970-01-01T00:33:20Z","response_completed_at":"1970-01-01T00:33:20Z","body":capture(after.1)});
    let directory = loaded.path.parent().unwrap();
    assert_recorded_response_with_policy_and_time_copies(
        ResponseAssertionOptions {
            case_id: "case".into(),
            request: directory.join("request.json"),
            expected_response: directory.join("expected.json"),
            actual_response: directory.join("actual.json"),
            policy: loaded.path.clone(),
        },
        &serde_json::to_vec(&json!({"method":"GET","uri":path,"timestamp":"1970-01-01T00:16:40Z"}))
            .unwrap(),
        &serde_json::to_vec(&expected).unwrap(),
        &serde_json::to_vec(&actual).unwrap(),
        loaded,
        &Default::default(),
        extent,
    )
    .unwrap()
}

const SOURCE: &str = "https://example.test/auth?state=eyJfake.invalid.source";
const TARGET: &str = "https://example.test/auth?state=eyJfake.invalid.target";

#[test]
fn scoped_response_identity_observes_opaque_json_and_location_without_authentication() {
    let (_directory, loaded) = fixture();
    let compare = |path| {
        compare_response(
            &loaded,
            path,
            (&[SOURCE], json!({"links": [SOURCE]})),
            (&[TARGET], json!({"links": [TARGET]})),
        )
    };
    let accepted = compare("/example/7");
    assert!(accepted.passed, "{:?}", accepted.differences);
    assert_eq!(accepted.identity_pairs.len(), 2);
    assert!(
        accepted
            .identity_pairs
            .iter()
            .all(|pair| pair.position.is_some())
    );
    let evidence = serde_json::to_string(&accepted.inferences).unwrap();
    assert!(evidence.contains("/links/0") && evidence.contains("/location/0"));
    assert!(evidence.contains("builtin.identity") && !evidence.contains("builtin.auth"));
    assert!(!evidence.contains(SOURCE) && !evidence.contains(TARGET));
    assert!(!compare("/other/7").passed);
}

#[test]
fn response_identity_preserves_presence_cardinality_and_unowned_values() {
    let (_directory, loaded) = fixture();
    let compare = |headers: &[&str], body: Value| {
        compare_response(
            &loaded,
            "/example/7",
            (&[SOURCE], json!({"links": [SOURCE], "plain": SOURCE})),
            (headers, body),
        )
    };
    for (headers, body) in [
        (&[][..], json!({"links": [TARGET], "plain": SOURCE})),
        (
            &[TARGET, TARGET][..],
            json!({"links": [TARGET], "plain": SOURCE}),
        ),
        (
            &[TARGET][..],
            json!({"links": [TARGET, TARGET], "plain": SOURCE}),
        ),
        (&[TARGET][..], json!({"links": [TARGET], "plain": TARGET})),
        (&[TARGET][..], json!({"links": [{}], "plain": SOURCE})),
    ] {
        assert!(!compare(headers, body).passed);
    }
}

#[test]
fn session_response_requires_exact_identifiers_without_loading_inferred_keys() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policy.yaml");
    std::fs::write(
        &path,
        "format: traffic-policy/v3\nsignatures:\n  default: {kind: jwt, algorithm: HS256, key: {kind: target_env, name: MISSING_RESPONSE_KEY_FOR_TEST}}\n",
    )
    .unwrap();
    let runtime = ResponseAssertionRuntime::load_for_session(&path).unwrap();
    let report = compare_response(
        &runtime.policy,
        "/implicit",
        (&[SOURCE], json!({"payload": SOURCE})),
        (&[TARGET], json!({"payload": TARGET})),
    );
    assert!(!report.passed);
    assert!(report.identity_pairs.is_empty());
    assert!(report.inferences.is_empty());
    assert!(report.differences.iter().any(|d| d.pointer == "/payload"));
}

#[test]
fn session_response_validates_presigned_urls_in_values_and_location() {
    let (_directory, mut loaded) = fixture();
    loaded.use_opaque_response_values();
    let signed = |time, signature: char| {
        format!(
            "https://store.example.test/object?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date={time}&X-Amz-Credential=fixture%2F19700101%2Fregion%2Fs3%2Faws4_request&X-Amz-Expires=3600&X-Amz-SignedHeaders=host&X-Amz-Signature={}",
            signature.to_string().repeat(64)
        )
    };
    let source = signed("19700101T001640Z", 'a');
    let target = signed("19700101T003320Z", 'b');
    let compare = |body: &str, location: &str| {
        compare_response(
            &loaded,
            "/implicit",
            (&[&source], json!({"upload_url": source})),
            (&[location], json!({"upload_url": body})),
        )
    };
    let report = compare(&target, &target);
    let rule = traffic_policy_value::auth::SIGV4_RULE_ID;
    assert!(report.passed, "{:?}", report.differences);
    assert!(report.applied_body_rule_ids.iter().any(|id| id == rule));
    assert!(report.applied_header_rule_ids.iter().any(|id| id == rule));
    assert!(report.inferences.is_empty());
    assert!(report.identity_pairs.is_empty());

    for invalid in [
        target.replace("003320Z", "003330Z"),
        target.replace("X-Amz-SignedHeaders=host", "X-Amz-SignedHeaders=other"),
        target.replace("aws4_request", "incorrect"),
        target.replace(&"b".repeat(64), "invalid"),
        target.replace("/object?", "/other?"),
        format!("{target}&X-Amz-Date=19700101T003320Z"),
        "https://store.example.test/object?X-Amz-Signature".to_owned(),
        "https://store.example.test/object?id=ordinary".to_owned(),
    ] {
        assert!(!compare(&invalid, &target).passed, "{invalid}");
        let report = compare(&target, &invalid);
        assert!(!report.passed, "{invalid}");
        assert!(report.deferred_header_differences.is_empty());
    }
}

#[test]
fn session_response_defers_only_unowned_missing_null_and_empty_values() {
    let (_directory, mut loaded) = fixture();
    let comparison = |loaded: &LoadedReplayPolicy, source, target| {
        compare_response(loaded, "/example/7", (&[], source), (&[], target))
    };
    let source = json!({"missing":null,"empty":"","required":"value","links":[null]});
    let target = json!({"empty":null,"present":"","required":"value","links":[null]});
    assert!(!comparison(&loaded, source.clone(), target.clone()).passed);
    loaded.use_opaque_response_values();
    let report = comparison(&loaded, source.clone(), target.clone());
    assert!(report.passed, "{:?}", report.differences);
    assert_eq!(report.deferred_optional_differences.len(), 3);

    let unowned_nonempty_missing = json!({"empty":null,"present":"","links":[null]});
    assert!(!comparison(&loaded, source.clone(), unowned_nonempty_missing).passed);
    let unowned_nonempty_empty = json!({"empty":null,"present":"","required":"","links":[null]});
    assert!(!comparison(&loaded, source.clone(), unowned_nonempty_empty).passed);
    let protected = json!({"empty":null,"present":"","required":"value","links":[""]});
    let report = comparison(&loaded, source, protected);
    assert!(!report.passed);
    assert!(
        report
            .deferred_optional_differences
            .iter()
            .all(|finding| finding.pointer != "/links/0")
    );
}

#[test]
fn session_response_keeps_meaningful_values_distinct_from_optional_states() {
    let (_directory, mut loaded) = fixture();
    loaded.use_opaque_response_values();
    let compare =
        |source, target| compare_response(&loaded, "/example/7", (&[], source), (&[], target));
    let optional = [
        (json!({}), OptionalState::Missing),
        (json!({"keya": null}), OptionalState::Null),
        (json!({"keya": ""}), OptionalState::EmptyString),
    ];
    let meaningful = json!({"keya": "abc"});

    for (source, source_state) in &optional {
        for (target, target_state) in &optional {
            let report = compare(source.clone(), target.clone());
            assert!(report.passed, "{:?}", report.differences);
            if source_state == target_state {
                assert!(report.deferred_optional_differences.is_empty());
            } else {
                assert_eq!(
                    report.deferred_optional_differences,
                    [OptionalDifference {
                        pointer: "/keya".into(),
                        source: *source_state,
                        target: *target_state,
                    }]
                );
            }
        }
        for (before, after) in [
            (meaningful.clone(), source.clone()),
            (source.clone(), meaningful.clone()),
        ] {
            let report = compare(before, after);
            assert!(!report.passed);
            assert!(report.deferred_optional_differences.is_empty());
            assert!(
                report
                    .differences
                    .iter()
                    .any(|difference| difference.pointer == "/keya")
            );
        }
    }
}

#[test]
fn session_response_defers_ordinary_header_findings_at_head_and_completion() {
    let (_directory, mut loaded) = fixture();
    let source = json!({
        "cache-control": ["no-cache"],
        "content-disposition": ["attachment; filename=report-2026-11-27.docx"],
        "location": [SOURCE],
    });
    let target = json!({
        "content-disposition": ["attachment; filename=report-2026-11-28.docx"],
        "location": [TARGET, TARGET],
        "vary": ["accept-language"],
    });
    let compare = |loaded: &LoadedReplayPolicy, extent| {
        compare_response_at(
            loaded,
            "/implicit",
            (source.clone(), json!({})),
            (target.clone(), json!({})),
            extent,
        )
    };
    assert!(!compare(&loaded, ResponseExtent::Complete).passed);
    loaded.use_opaque_response_values();
    for extent in [ResponseExtent::Headers, ResponseExtent::Complete] {
        let report = compare(&loaded, extent);
        assert!(report.passed, "{:?}", report.differences);
        assert_eq!(
            report.deferred_header_differences,
            ["cache-control", "content-disposition", "location", "vary"]
        );
    }
}

#[test]
fn session_response_keeps_stream_and_explicit_header_failures_blocking() {
    let (_directory, mut loaded) = fixture();
    loaded.use_opaque_response_values();
    let report = compare_response_at(
        &loaded,
        "/example/7",
        (
            json!({
                "content-type": ["text/event-stream"],
                "sec-websocket-protocol": ["graphql-transport-ws"],
                "location": [SOURCE],
            }),
            json!({}),
        ),
        (
            json!({
                "content-type": ["application/json"],
                "sec-websocket-protocol": ["graphql-ws"],
            }),
            json!({}),
        ),
        ResponseExtent::Headers,
    );
    assert!(!report.passed);
    assert!(report.deferred_header_differences.is_empty());
    for pointer in [
        "$headers/content-type",
        "$headers/sec-websocket-protocol",
        "$headers/location",
    ] {
        assert!(
            report
                .differences
                .iter()
                .any(|difference| difference.pointer == pointer)
        );
    }
}

#[test]
fn session_defers_empty_collections_only_for_missing_or_null_members() {
    let (_directory, mut loaded) = fixture();
    loaded.use_opaque_response_values();
    let check =
        |source, target| compare_response(&loaded, "/example/7", (&[], source), (&[], target));
    let array = json!({"items":[{"a/b": []}]});
    for (other, state) in [
        (json!({"items":[{}]}), OptionalState::Missing),
        (json!({"items":[{"a/b":null}]}), OptionalState::Null),
    ] {
        for (before, after, source, target) in [
            (&array, &other, OptionalState::EmptyArray, state),
            (&other, &array, state, OptionalState::EmptyArray),
        ] {
            let result = check(before.clone(), after.clone());
            assert!(result.passed, "{:?}", result.differences);
            assert_eq!(
                result.deferred_optional_differences,
                [OptionalDifference {
                    pointer: "/items/0/a~1b".into(),
                    source,
                    target
                }]
            );
        }
    }
    for (source, target) in [
        (json!({"a":[]}), json!({"a":[0]})),
        (json!({"a":[]}), json!({"a":""})),
        (json!({"a":[null]}), json!({"a":[[]]})),
        (json!({"links":[null]}), json!({"links":[[]]})),
        (json!([]), json!(null)),
    ] {
        let result = check(source, target);
        assert!(!result.passed);
        assert!(result.deferred_optional_differences.is_empty());
    }
}
