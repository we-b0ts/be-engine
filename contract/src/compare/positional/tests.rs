use crate::{
    codec::{Codec, CodecView},
    compare::{AnchorClocks, Comparison, Field, RuleMetadata, compare_all, compare_logical_all},
    identity::{IdentityDecision, IdentityScope, IdentityStore},
    rule::FieldContract,
};
use serde_json::{Value, json};

struct ReplayValues;
impl RuleMetadata for ReplayValues {
    fn infers_positional_identities(&self) -> bool {
        true
    }
    fn requires_unselected_text_authentication(&self, value: &str) -> bool {
        value.starts_with("Bearer ")
    }
}

fn compare(source: &Value, target: &Value, fields: &[Field<'_>]) -> Comparison {
    compare_all(
        source,
        target,
        fields,
        &[],
        &[],
        AnchorClocks::default(),
        &[],
        &ReplayValues,
    )
}

fn observe(store: &mut IdentityStore, mut comparison: Comparison) -> anyhow::Result<()> {
    assert!(comparison.passed(), "{:?}", comparison.differences);
    comparison.scope_identity_positions(&["primary-response"]);
    let decision =
        IdentityDecision::prepare_in_scope(IdentityScope::Session, comparison.identity_pairs())?;
    store.commit(decision)
}

#[test]
fn first_scalar_pair_is_reported_and_conflicts_are_location_specific() {
    let mut store = IdentityStore::default();
    store.configure_session(10).unwrap();
    let source = json!({"items":[{"value":"x"},{"value":"x"}],"count":3});
    let target = json!({"items":[{"value":9},{"value":true}],"count":"three"});
    let first = compare(&source, &target, &[]);
    assert!(first.evaluated.contains("builtin.identity"));
    assert!(!first.inferences.is_empty());
    observe(&mut store, first).unwrap();
    observe(&mut store, compare(&source, &target, &[])).unwrap();
    let target = json!({"items":[{"value":10},{"value":true}],"count":"three"});
    assert!(observe(&mut store, compare(&source, &target, &[])).is_err());
}

#[test]
fn exact_observations_anchor_values_and_structural_rules_keep_precedence() {
    let mut store = IdentityStore::default();
    store.configure_session(10).unwrap();
    let source = json!({"member":[1,2],"value":"fixed"});
    observe(&mut store, compare(&source, &source, &[])).unwrap();
    let different = json!({"member":[1,2],"value":"changed"});
    assert!(observe(&mut store, compare(&source, &different, &[])).is_err());
    let exact = [Field {
        rule_id: "fixed",
        pointer: "/value",
        contract: &FieldContract::Exact,
    }];
    assert!(!compare(&source, &different, &exact).passed());
    let reordered = json!({"member":[2,1],"value":"fixed"});
    assert_eq!(
        compare(&source, &reordered, &[]).differences[0].reason,
        "array element order changed"
    );
    assert!(!compare(&source, &json!({"member":[1,2]}), &[]).passed());
    assert!(!compare(&json!("Bearer bad"), &json!("opaque"), &[]).passed());
}

#[test]
fn protobuf_scopes_identity_by_wire_path_and_keeps_unknown_fields_exact() {
    let decode = |alias: &str, scalar: u8, unknown: u8| {
        let codec = Codec::registered(
            "protobuf",
            json!({"fields":{alias:{"field_path":[1],"field_type":"uint64"}}}),
        )
        .unwrap();
        CodecView::decode(
            &codec,
            &[8, scalar, 16, unknown],
            traffic_extensions::codecs(),
        )
        .unwrap()
    };
    let project_compare = |source: &crate::codec::DecodedDocument,
                           target: &crate::codec::DecodedDocument| {
        let mut compared = compare_logical_all(
            &source.logical_positional_view(&[], true),
            &target.logical_positional_view(&[], true),
            &[],
            &[],
            &[],
            AnchorClocks::default(),
            &[],
            &ReplayValues,
        );
        compared.scope_codec_positions(source);
        compared
    };
    let mut store = IdentityStore::default();
    store.configure_session(10).unwrap();
    observe(
        &mut store,
        project_compare(&decode("/id", 2, 9), &decode("/id", 3, 9)),
    )
    .unwrap();
    assert!(
        observe(
            &mut store,
            project_compare(&decode("/newAlias", 2, 9), &decode("/newAlias", 4, 9))
        )
        .is_err()
    );
    assert!(!project_compare(&decode("/id", 2, 9), &decode("/id", 3, 8)).passed());
}
