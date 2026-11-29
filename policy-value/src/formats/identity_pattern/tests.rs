use serde_json::json;
use traffic_contract::compare::AnchorClocks;

use super::*;
use crate::fields::GlobalField;

fn compare_text(
    source: &Value,
    target: &Value,
    patterns: &[IdentityPattern],
) -> Result<LeafObservations, String> {
    compare(
        LeafContext {
            source,
            target,
            source_pointer: "",
            target_pointer: "",
            source_root: source,
            target_root: target,
            clocks: AnchorClocks::default(),
        },
        patterns,
    )
}

#[test]
fn whole_identity_and_named_capture_support_comparison_and_rebuilding() -> Result<()> {
    let field: GlobalField = serde_json::from_value(json!({
        "kind": "identity",
        "patterns": "wss://example[.]test/sessions/(?P<session_id>vnc-[a-z]+)"
    }))?;
    let source = json!("wss://example.test/sessions/vnc-source");
    let target = json!("wss://example.test/sessions/vnc-target");
    let patterns = field.identity_patterns();
    let document = Document::select(&source, patterns)?.unwrap();
    assert_eq!(document.logical, json!({"session_id": "vnc-source"}));
    assert_eq!(
        document.rebuild(&json!({"session_id": "vnc-target"}))?,
        target.as_str().unwrap()
    );
    assert!(
        document
            .rebuild(&json!({"session_id": "vnc-invalid/add"}))
            .is_err()
    );
    let observed = compare_text(&source, &target, patterns).unwrap();
    assert_eq!(observed.identities.len(), 2);
    assert_eq!(observed.identities[0].source, source.to_string());
    assert_eq!(observed.identities[0].target, target.to_string());
    assert_eq!(observed.identities[1].source, r#""vnc-source""#);
    assert_eq!(observed.identities[1].target, r#""vnc-target""#);
    Ok(())
}

#[test]
fn only_the_source_selected_whole_expression_can_authorize_a_change() -> Result<()> {
    let field: GlobalField = serde_json::from_value(json!({
        "kind": "identity",
        "patterns": ["session-[0-9]+", "msg-[0-9]+"]
    }))?;
    let patterns = field.identity_patterns();
    let source = json!("session-1");
    assert!(compare_text(&source, &json!("session-2"), patterns).is_ok());
    assert!(compare_text(&source, &json!("msg-2"), patterns).is_err());
    assert!(compare_text(&source, &json!("session-2\n"), patterns).is_err());
    let unrelated = json!("external-session-1");
    assert!(compare_text(&unrelated, &unrelated, patterns).is_ok());
    assert!(compare_text(&unrelated, &json!("external-session-2"), patterns).is_err());
    let malformed = json!({"kind":"identity", "patterns":"["});
    assert!(serde_json::from_value::<GlobalField>(malformed).is_err());
    assert!(IdentityPattern::new("a)|(?:b".into()).is_err());
    let empty = json!({"kind":"identity", "patterns":[]});
    assert!(serde_json::from_value::<GlobalField>(empty).is_err());
    let bare = json!({"kind":"identity"});
    let field: GlobalField = serde_json::from_value(bare.clone())?;
    assert_eq!(serde_json::to_value(field)?, bare);
    Ok(())
}

#[test]
fn conflicting_patterns_and_overlapping_named_captures_are_ambiguous() -> Result<()> {
    let value = json!("id-789");
    let overlapping = [
        IdentityPattern::new("id-[0-9]+".into())?,
        IdentityPattern::new("id-.*".into())?,
    ];
    assert!(Document::select(&value, &overlapping).is_err());
    let nested = [IdentityPattern::new(
        "(?P<whole>id-(?P<suffix>[0-9]+))".into(),
    )?];
    assert!(Document::select(&value, &nested).is_err());
    Ok(())
}

#[test]
fn source_without_a_matching_identity_expression_keeps_builtin_time_inference() -> Result<()> {
    use std::collections::BTreeMap;

    use crate::fields::{FieldOrigin, FieldPlan, TimePolicy};
    use traffic_contract::rule::FieldContract;

    let fields = BTreeMap::from([(
        "/value".into(),
        serde_json::from_value(json!({"kind":"identity", "patterns":"id-[0-9]+"}))?,
    )]);
    let time = TimePolicy::default();
    let plan = FieldPlan::new(&fields, &time, traffic_extensions::policies());
    let source = serde_json::from_value(json!({"value": "2026-11-29T02:00:01Z"}))?;
    let unmatched = plan.prepare_json_fields(&source, AnchorClocks::default())?;
    assert!(unmatched.native.is_empty());
    assert!(matches!(
        &*unmatched.comparison,
        [field] if field.origin == FieldOrigin::Inferred
            && matches!(field.contract, FieldContract::Time { .. })
    ));

    let source = serde_json::from_value(json!({"value": "id-712"}))?;
    let matched = plan.prepare_json_fields(&source, AnchorClocks::default())?;
    assert_eq!(matched.native[0].pointer, "/value");
    assert!(matched.comparison.is_empty());
    Ok(())
}
