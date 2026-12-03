use super::*;

#[test]
fn dependency_delivery_does_not_spend_identity_quota_on_unchanged_positions() {
    let mut comparison = Comparison::default();
    for _ in 0..21_000 {
        comparison.observe_positional_bytes("/row", b"same", b"same");
    }
    comparison.observe_positional_bytes("/changed", b"source", b"target");
    comparison
        .identities
        .observe(&json!("explicit"), &json!("explicit"))
        .unwrap();
    assert_eq!(comparison.identity_pairs().len(), 21_002);
    let delivery = comparison.dependency_delivery_identity_pairs();
    assert_eq!(delivery.len(), 2);
    assert!(crate::identity::IdentityDecision::prepare("test", delivery).is_ok());
}
use serde_json::json;

fn contract(format: IdentityFormat) -> FieldContract {
    FieldContract::Identity {
        prefix: "msg_".into(),
        format,
    }
}

#[test]
fn registered_identity_preserves_bounded_unicode_prefixes() {
    let prefix = "前缀".repeat(30);
    let contract = FieldContract::Identity {
        prefix: prefix.clone(),
        format: IdentityFormat::String,
    };
    let result = crate::compare::test_compare(
        &json!(format!("{prefix}one")),
        &json!(format!("{prefix}two")),
        &[Field {
            rule_id: "prefix",
            pointer: "",
            contract: &contract,
        }],
        AnchorClocks::default(),
    );
    assert!(result.passed(), "{:?}", result.differences);
}

#[test]
fn identities_span_rule_ids_and_preserve_bijection_without_cross_case_state() {
    let contract = contract(IdentityFormat::Decimal);
    let compare = |source: Value, target: Value, id: &str| {
        crate::compare::test_compare(
            &source,
            &target,
            &[Field {
                rule_id: id,
                pointer: "",
                contract: &contract,
            }],
            AnchorClocks::default(),
        )
    };
    let mut result = compare(json!("msg_11"), json!("msg_1001"), "added");
    result.merge_and_validate(compare(json!("msg_11"), json!("msg_1001"), "delta"));
    assert!(result.passed());
    let mut wrong_reference = result.clone();
    wrong_reference.merge_and_validate(compare(json!("msg_11"), json!("msg_1002"), "done"));
    assert!(!wrong_reference.passed());
    result.merge_and_validate(compare(json!("msg_12"), json!("msg_1001"), "second-item"));
    assert!(!result.passed());
    assert!(compare(json!("msg_11"), json!("msg_9000"), "next-case").passed());
}

#[test]
fn identity_strings_validate_uuid_canonical_form_and_decimal_boundaries() {
    for (format, source, target, passed) in [
        (
            IdentityFormat::Decimal,
            "msg_1",
            "msg_18446744073709551615",
            true,
        ),
        (
            IdentityFormat::Decimal,
            "msg_1",
            "msg_18446744073709551616",
            false,
        ),
        (IdentityFormat::Decimal, "msg_0", "msg_1", false),
        (IdentityFormat::Decimal, "msg_01", "msg_1", false),
        (
            IdentityFormat::Uuid,
            "msg_11111111-1111-4111-8111-111111111111",
            "msg_22222222-2222-4222-8222-222222222222",
            true,
        ),
        (
            IdentityFormat::Uuid,
            "msg_11111111-1111-4111-8111-111111111111",
            "msg_00000000-0000-0000-0000-000000000000",
            false,
        ),
    ] {
        let contract = contract(format);
        assert_eq!(
            crate::compare::test_compare(
                &json!(source),
                &json!(target),
                &[Field {
                    rule_id: "identity",
                    pointer: "",
                    contract: &contract
                }],
                AnchorClocks::default()
            )
            .passed(),
            passed
        );
    }
}

#[test]
fn identity_state_is_bounded_and_existing_entities_remain_valid_at_limit() {
    let mut state = Bijection::default();
    for index in 0u64..4096 {
        let digest: [u8; 32] = Sha256::digest(index.to_be_bytes()).into();
        state.bind(digest, digest).unwrap();
    }
    let existing = Sha256::digest(0u64.to_be_bytes()).into();
    state.bind(existing, existing).unwrap();
    assert!(
        state
            .bind(Sha256::digest(4096u64.to_be_bytes()).into(), [0; 32])
            .is_err()
    );
}

#[test]
fn fixed_hex_identity_validates_both_sides_and_preserves_shared_bijection() {
    let contract = contract(IdentityFormat::Hex(12));
    let compare = |a: &str, b: &str| {
        crate::compare::test_compare(
            &json!(a),
            &json!(b),
            &[Field {
                rule_id: "hex",
                pointer: "",
                contract: &contract,
            }],
            AnchorClocks::default(),
        )
    };
    let source = "msg_0123456789ab";
    let target = "msg_abcdef123456";
    assert!(compare(source, target).passed());
    for bad in [
        "msg_ABCDEF123456",
        "msg_abcdef12345",
        "msg_abcdef1234567",
        "msg_abcdef12345g",
        "msg_abcdef１２３４５６",
        "bad_abcdef123456",
    ] {
        assert!(!compare(source, bad).passed(), "{bad}");
        assert!(!compare(bad, target).passed(), "{bad}");
    }
    let mut state = compare(source, target);
    state.merge_and_validate(compare(source, target));
    assert!(state.passed());
    let mut changed = state.clone();
    changed.merge_and_validate(compare(source, "msg_abcdef654321"));
    assert!(!changed.passed());
    state.merge_and_validate(compare("msg_0123456789ac", target));
    assert!(!state.passed());
}

#[test]
fn numeric_and_string_ids_have_distinct_typed_keys_without_relaxing_scalar_types() {
    let contract = FieldContract::Identity {
        prefix: String::new(),
        format: IdentityFormat::Decimal,
    };
    let compare = |source: Value, target: Value| {
        crate::compare::test_compare(
            &source,
            &target,
            &[Field {
                rule_id: "numeric",
                pointer: "",
                contract: &contract,
            }],
            AnchorClocks::default(),
        )
    };
    let mut numeric = compare(json!(11), json!(1011));
    assert!(numeric.passed());
    numeric.merge_and_validate(compare(json!("11"), json!("1012")));
    assert!(numeric.passed());
    numeric.merge_and_validate(compare(json!("11"), json!("1013")));
    assert!(!numeric.passed());
    for (source, target) in [
        (json!(11), json!("1011")),
        (json!("11"), json!(1011)),
        (json!(0), json!(10)),
        (json!(-1), json!(10)),
        (json!(1.0), json!(10)),
    ] {
        assert!(!compare(source, target).passed());
    }
}

#[test]
fn base64url_tokens_require_the_declared_length_and_url_safe_alphabet() {
    let contract = FieldContract::Identity {
        prefix: String::new(),
        format: IdentityFormat::Base64Url(8),
    };
    let compare = |source: &str, target: &str| {
        crate::compare::test_compare(
            &json!(source),
            &json!(target),
            &[Field {
                rule_id: "session",
                pointer: "",
                contract: &contract,
            }],
            AnchorClocks::default(),
        )
    };
    assert!(compare("abCD12_-", "zyXW98_-").passed());
    for bad in ["abCD12+_", "abCD12/8", "abCD12==", "short", "overlong12"] {
        assert!(!compare("abCD12_-", bad).passed());
        assert!(!compare(bad, "abCD12_-").passed());
    }
}

#[test]
fn full_prefixed_values_are_distinct_and_same_values_link_across_formats_and_paths() {
    let decimal = FieldContract::Identity {
        prefix: "user_".into(),
        format: IdentityFormat::Decimal,
    };
    let other = FieldContract::Identity {
        prefix: "order_".into(),
        format: IdentityFormat::Decimal,
    };
    let fields = [
        Field {
            rule_id: "ids",
            pointer: "/user",
            contract: &decimal,
        },
        Field {
            rule_id: "ids",
            pointer: "/order",
            contract: &other,
        },
    ];
    assert!(
        crate::compare::test_compare(
            &json!({"user":"user_11","order":"order_11"}),
            &json!({"user":"user_1011","order":"order_1012"}),
            &fields,
            AnchorClocks::default(),
        )
        .passed()
    );
    let decimal = FieldContract::Identity {
        prefix: "".into(),
        format: IdentityFormat::Decimal,
    };
    let hex = FieldContract::Identity {
        prefix: "".into(),
        format: IdentityFormat::Hex(2),
    };
    let fields = [
        Field {
            rule_id: "ids",
            pointer: "/id",
            contract: &decimal,
        },
        Field {
            rule_id: "ids",
            pointer: "/item/id",
            contract: &hex,
        },
    ];
    let source = json!({"id":"11","item":{"id":"11"}});
    assert!(
        crate::compare::test_compare(
            &source,
            &json!({"id":"22","item":{"id":"22"}}),
            &fields,
            AnchorClocks::default()
        )
        .passed()
    );
    assert!(
        !crate::compare::test_compare(
            &source,
            &json!({"id":"22","item":{"id":"33"}}),
            &fields,
            AnchorClocks::default()
        )
        .passed()
    );
}
