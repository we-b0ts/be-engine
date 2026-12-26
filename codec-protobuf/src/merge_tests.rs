use super::*;
use serde_json::json;

fn configuration(alias: &str, numbers: &[u32], field_type: &str) -> Value {
    serde_json::from_value(json!({"fields": {
        (alias): { "field_path": numbers, "field_type": field_type }
    }}))
    .unwrap()
}

#[test]
fn merge_rejects_cross_schema_aliases_before_the_first_payload() {
    let parent = configuration("/account", &[1], "message");
    for incompatible in [
        configuration("/id", &[1], "uint32"),
        configuration("/account", &[2], "message"),
        configuration("/account/id", &[2], "uint32"),
        configuration("/id", &[1, 2], "uint32"),
    ] {
        assert!(ProtobufProvider.prepare(&incompatible).is_ok());
        for inputs in [[&parent, &incompatible], [&incompatible, &parent]] {
            assert!(ProtobufProvider.merge(&inputs).is_err(), "{incompatible:?}");
        }
    }
}

#[test]
fn merged_schema_resolves_shared_parents_and_repeated_declarations() {
    let parent = configuration("/account", &[1], "message");
    let child = configuration("/account/id", &[1, 2], "uint32");
    let merged = ProtobufProvider.merge(&[&child, &parent, &child]).unwrap();
    let prepared = ProtobufProvider.prepare(&merged).unwrap();
    assert_eq!(prepared.bind_field("/account/id").unwrap().position, "/1/2");
    let document = prepared.decode(&[10, 2, 16, 3]).unwrap();
    assert_eq!(
        serde_json::to_value(document.value().pointer("/account/id")).unwrap(),
        json!(3)
    );
}

#[test]
fn the_binding_limit_applies_to_the_union_after_deduplication() {
    let declarations: Vec<_> = (1..=257)
        .map(|i| configuration(&format!("/field{i}"), &[i], "uint32"))
        .collect();
    let mut inputs = declarations.iter().take(256).collect::<Vec<_>>();
    assert!(ProtobufProvider.merge(&inputs).is_ok());
    inputs.push(&declarations[0]);
    assert!(ProtobufProvider.merge(&inputs).is_ok());
    inputs.push(&declarations[256]);
    assert!(ProtobufProvider.merge(&inputs).is_err());
}
