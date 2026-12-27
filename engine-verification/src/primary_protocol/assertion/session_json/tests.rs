use super::*;
use serde_json::json;

fn runtime(extra: &str) -> ResponseAssertionRuntime {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    std::fs::write(&policy, format!("format: traffic-policy/v3\n{extra}")).unwrap();
    ResponseAssertionRuntime::load_for_session(&policy).unwrap()
}

fn body(pointer: &str, change: BodyChange) -> Finding {
    Finding::ResponseBody {
        pointer: pointer.into(),
        change,
    }
}

#[test]
fn arrays_have_one_structural_finding_but_keep_independent_members() -> Result<()> {
    let runtime = runtime("");
    let before = br#"{"a":[{"k":3},{"k":2}],"b":[1,2],"c":[null,0],"d":"gone"}"#;
    let after = br#"{"a":[{"k":2},{"k":3}],"b":[3],"c":[[],null],"e":"new"}"#;
    let findings = runtime
        .verify_session_json("GET", "/example", before, after)
        .unwrap()?;
    assert_eq!(
        findings,
        [
            body("/a", BodyChange::ArrayOrder),
            body("/b", BodyChange::ArrayLength),
            body("/c/0", BodyChange::Type),
            body("/c/1", BodyChange::Type),
            body("/d", BodyChange::Missing),
            body("/e", BodyChange::Unexpected),
        ]
    );
    for row in findings {
        let bytes = serde_json::to_vec(&row)?;
        assert_eq!(serde_json::from_slice::<Finding>(&bytes)?, row);
    }
    Ok(())
}

#[test]
fn optional_states_match_the_normalizing_assertion_even_beside_a_hard_value_change() -> Result<()> {
    let runtime = runtime("");
    let options = [
        json!({}),
        json!({"x":null}),
        json!({"x":""}),
        json!({"x":[]}),
        json!({"x":[1]}),
        json!({"x":false}),
        json!({"x":0}),
    ];
    for left in &options {
        for right in &options {
            let source = json!({"a":left,"b": [null, {"x":right}],"c":null,"d":1});
            let target = json!({"a":right,"b": ["", {"x":left}],"c":[],"d":2});
            let normalized = &mut target.clone();
            let expected = json_optional::normalize(&source, normalized, |_| false);
            let rows = runtime
                .verify_session_json(
                    "GET",
                    "/example",
                    &serde_json::to_vec(&source)?,
                    &serde_json::to_vec(&target)?,
                )
                .unwrap()?;
            let found: Vec<_> = rows
                .iter()
                .filter_map(|row| match row {
                    Finding::ResponseOptional(diff) => Some(diff.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(found, expected, "{source} vs {target}");
            assert!(rows.contains(&body("/d", BodyChange::Value)));
            assert_eq!(
                rows.len(),
                expected.len()
                    + 1
                    + usize::from(source["a"] != normalized["a"])
                    + usize::from(source["b"] != normalized["b"])
            );
        }
    }
    Ok(())
}

#[test]
fn an_invalid_suffix_or_policy_never_becomes_an_independent_repair() {
    let plain = runtime("");
    for after in [
        &br#"{"a":2, "b":1, "b":2}"#[..],
        br#"{"a":2} trailing"#,
        br#"{"a":2,"b":9007199254740993.0}"#,
        br#"{"a":2,"#,
    ] {
        let outcome = plain.verify_session_json("GET", "/example", br#"{"a":1}"#, after);
        assert!(outcome.is_none_or(|result| result.is_err()));
    }
    for extra in [
        "json:\n  fields:\n    /a: {kind: exact}\n",
        "api:\n  GET /example:\n    response:\n      json:\n        /a: {kind: identity}\n",
    ] {
        assert!(
            runtime(extra)
                .verify_session_json("GET", "/example", br#"{"a":1}"#, br#"{"a":2}"#)
                .is_none()
        );
    }
    assert!(
        plain
            .verify_session_json("GET", "/example", b"not-json", b"[]")
            .is_none()
    );
}

#[test]
fn oversized_keys_suppress_only_the_path_and_truncation_requires_an_extra_difference() -> Result<()>
{
    let runtime = runtime("");
    let huge = "a".repeat(MAX_POINTER_BYTES + 1);
    let source = serde_json::to_vec(&json!({huge: 1, "z":true}))?;
    let report = runtime
        .verify_session_json("GET", "/example", &source, b"{}")
        .unwrap()?;
    assert_eq!(
        report,
        [Finding::LocationOmitted, body("/z", BodyChange::Missing)]
    );
    for count in [MAX_LOCATIONS, MAX_LOCATIONS + 1, MAX_LOCATIONS * 8] {
        let before = serde_json::to_vec(&vec![0; count])?;
        let after = serde_json::to_vec(&vec![1; count])?;
        let findings = runtime
            .verify_session_json("GET", "/example", &before, &after)
            .unwrap()?;
        assert_eq!(findings.len(), count.min(MAX_LOCATIONS + 1));
        assert_eq!(
            findings.last() == Some(&Finding::ResponseLimit),
            count > MAX_LOCATIONS
        );
    }
    let after = serde_json::to_vec(&vec![1; MAX_VALUE_NODES])?;
    let result = runtime
        .verify_session_json("GET", "/example", b"[0]", &after)
        .unwrap();
    assert!(result.unwrap_err().to_string().contains("nodes"));
    Ok(())
}
