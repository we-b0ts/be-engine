use serde_json::json;

use super::*;

#[test]
fn reports_optional_member_transitions_and_compares_using_the_source_shape() {
    let source = json!({
        "add_empty": "",
        "add_null": null,
        "nested": [{"key/with~punctuation": null}],
        "null_to_empty": null,
    });
    let mut target = json!({
        "remove_empty": "",
        "remove_null": null,
        "nested": [{}],
        "null_to_empty": "",
    });
    let findings = normalize(&source, &mut target, |_| false);
    assert_eq!(target, source);
    assert_eq!(findings.len(), 6);
    assert_eq!(
        serde_json::to_value(&findings).unwrap(),
        json!([
            {"pointer":"/add_empty", "source":"empty_string", "target":"missing"},
            {"pointer":"/add_null", "source":"null", "target":"missing"},
            {"pointer":"/nested/0/key~1with~0punctuation", "source":"null", "target":"missing"},
            {"pointer":"/null_to_empty", "source":"null", "target":"empty_string"},
            {"pointer":"/remove_empty", "source":"missing", "target":"empty_string"},
            {"pointer":"/remove_null", "source":"missing", "target":"null"},
        ])
    );
}

#[test]
fn does_not_normalize_array_order_or_cardinality_or_missing_subtrees() {
    let source = json!({
        "different_count": [null, "", 11],
        "reordered": [null, ""],
        "subtree": {"nested": null},
        "nonempty": "visible",
        "number": null,
        "whitespace": null,
    });
    let before = json!({
        "different_count": ["", 11],
        "reordered": ["", null],
        "target_subtree": {"nested": ""},
        "nonempty": "",
        "number": 0,
        "whitespace": " ",
    });
    let mut target = before.clone();
    assert!(normalize(&source, &mut target, |_| false).is_empty());
    assert_eq!(target, before);
}

#[test]
fn protects_explicit_fields_and_their_subtrees_but_preserves_array_positions() {
    let source = json!({
        "a": {"child": null},
        "b": "",
        "array": [1, null, {"p": ""}],
    });
    let mut target = json!({
        "a": {"child": ""},
        "array": [1, "", {"p": null}],
        "c": null,
    });
    let findings = normalize(&source, &mut target, |pointer| {
        matches!(pointer, "/a" | "/b" | "/c")
    });
    assert_eq!(
        target,
        json!({"a":{"child":""}, "array":[1,null,{"p":""}], "c":null})
    );
    assert_eq!(
        findings,
        [
            OptionalDifference {
                pointer: "/array/1".into(),
                source: OptionalState::Null,
                target: OptionalState::EmptyString,
            },
            OptionalDifference {
                pointer: "/array/2/p".into(),
                source: OptionalState::EmptyString,
                target: OptionalState::Null,
            },
        ]
    );
}

#[test]
fn empty_array_is_strict_at_explicit_pointers() {
    for other in [json!({}), json!({"key":null})] {
        let mut after = other.clone();
        assert!(normalize(&json!({"key":[]}), &mut after, |p| p == "/key").is_empty());
        assert_eq!(after, other);
    }
}
