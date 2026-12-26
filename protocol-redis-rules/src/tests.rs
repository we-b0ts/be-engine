use super::*;
use serde_json::json;
use std::collections::BTreeMap;

#[test]
fn exact_conflicts_use_the_same_bytes_as_runtime_selection() {
    let affix = KeySelector::Affix {
        prefix: "task:".into(),
        suffix: ":done".into(),
    };
    let numeric = KeySelector::Numeric {
        prefix: "task:".into(),
        suffix: ":done".into(),
    };
    for (key, text, digits) in [
        ("task:089:done", true, true),
        ("task::done", true, false),
        ("task:１２:done", true, false),
        ("task:8:no", false, false),
        ("Task:8:done", false, false),
    ] {
        let exact = KeySelector::Exact { value: key.into() };
        assert_eq!(exact.exact(), Some(key));
        for (pattern, expected) in [(&affix, text), (&numeric, digits)] {
            assert_eq!(pattern.matches(key.as_bytes()), expected);
            assert_eq!(pattern.may_overlap(&exact), expected);
            assert_eq!(exact.may_overlap(pattern), expected);
        }
    }
    assert!(affix.matches(b"task:\xff:done"));
    assert!(!numeric.matches(b"task:\xff:done"));
    assert!(numeric.may_overlap(&affix));
    assert!(!numeric.may_overlap(&KeySelector::Affix {
        prefix: "user:".into(),
        suffix: String::new(),
    }));
}

#[test]
fn script_declarations_check_the_full_digest_and_ordered_key_bounds() {
    use script::{ScriptSelector, supports_script};
    let document = json!({
        "resource": "db",
        "operation": "EVAL_RO",
        "script": {"sha256": "ab".repeat(32)},
        "keys": ["z", "a"]
    });
    let mut selector: ScriptSelector<String> = serde_json::from_value(document.clone()).unwrap();
    selector.validate().unwrap();
    assert_eq!(serde_json::to_value(&selector).unwrap(), document);
    assert!(supports_script("eval"));
    assert!(supports_script("eval_ro"));
    assert!(!supports_script("evalsha"));
    selector.script.sha256 = "AB".repeat(32);
    assert!(selector.validate().is_err());
    selector.script.sha256 = "ab".repeat(32);
    selector.keys[1] = "injection\n".into();
    assert!(selector.validate().is_err());
    selector.keys = vec!["key".into(); 33];
    assert!(selector.validate().is_err());
}

#[test]
fn publication_names_ports_and_message_paths_are_bounded_before_matching() {
    let conditions = BTreeMap::from([(
        "/message~1id".to_owned(),
        RedisPublishPredicate::Prefix {
            prefix: "probe:".to_owned(),
        },
    )]);
    let validate = |channels: &[&str], ports: &[u16]| {
        validate_publish("publisher", ports, channels.iter().copied(), &conditions)
    };
    validate(&["test"], &[6379]).unwrap();
    for channels in [vec![], vec![""], vec!["x", "x"], vec![" x"], vec!["a*"]] {
        assert!(validate(&channels, &[6379]).is_err());
    }
    for ports in [vec![], vec![6379, 6379], vec![0], vec![10; 65]] {
        assert!(validate(&["x"], &ports).is_err());
    }
    let wildcard = BTreeMap::from([(
        "/*".into(),
        RedisPublishPredicate::Equals { equals: json!("x") },
    )]);
    assert!(validate_publish("publisher", &[6379], ["x"].into_iter(), &wildcard).is_err());
}
