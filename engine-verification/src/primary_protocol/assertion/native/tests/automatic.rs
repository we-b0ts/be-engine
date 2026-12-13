use super::*;

#[test]
fn protobuf_uses_value_shapes_and_explicit_path_precedence() {
    let mut context =
        NativeResponseContext::from_rules(&[], Path::new("."), Path::new(".")).unwrap();
    context.codec = Some(serde_yaml::from_str(
        "kind: protobuf\nfields:\n  /1: {field_path: [1], field_type: uint64}\n  /2: {field_path: [2], field_type: string}\n",
    ).unwrap());
    let message = |mut stamp: u64, id: &str| {
        let mut raw = vec![0x08];
        while stamp >= 0x80 {
            raw.push(stamp as u8 | 0x80);
            stamp >>= 7;
        }
        raw.extend([stamp as u8, 0x12, u8::try_from(id.len()).unwrap()]);
        raw.extend_from_slice(id.as_bytes());
        raw
    };
    let a = "2b15eede-be8a-4d82-b0e4-b91d6d3e4cd4";
    let b = "fa54cf13-e012-4e07-8852-3b0dd5ed92c5";
    let first = 1_700_000_000;
    let second = 1_800_000_000;
    let observations = traffic_contract::time::ClockPair {
        source: chrono::DateTime::from_timestamp(first as i64, 0),
        target: chrono::DateTime::from_timestamp(second as i64, 0),
    };
    let clocks = AnchorClocks::for_response(observations, observations);
    let empty = "format: traffic-policy/v3\n";
    let compare = |target: &[u8], policy: &str| {
        let mut policy = crate::policy::parse_and_compile_policy(policy).unwrap();
        policy
            .global_json
            .as_mut()
            .unwrap()
            .enable_positional_identities();
        context
            .compare_encoded_global(
                &message(first, a),
                target,
                &[],
                policy.global_json.as_ref(),
                clocks,
            )
            .unwrap()
    };
    let target = message(second, b);
    let passed = compare(&target, empty);
    assert!(passed.passed(), "{:?}", passed.differences);
    assert_eq!(passed.identity_pairs().len(), 1);
    assert_eq!(passed.time_validations["builtin.time"], 1);
    assert!(!compare(&message(second + 3, b), empty).passed());
    assert!(
        !compare(
            &target,
            &format!("{empty}json:\n  fields:\n    /2: {{kind: exact}}\n")
        )
        .passed()
    );
}

#[test]
fn protobuf_string_schema_uses_builtin_time_without_a_field_time_rule() {
    let mut context =
        NativeResponseContext::from_rules(&[], Path::new("."), Path::new(".")).unwrap();
    context.codec = Some(
        serde_yaml::from_str(
            "kind: protobuf\nfields:\n  /stamp: {field_path: [1], field_type: string}\n",
        )
        .unwrap(),
    );
    let policy = crate::policy::parse_and_compile_policy("format: traffic-policy/v3\n").unwrap();
    let field = |number: u8, text: &str| {
        let mut bytes = vec![number << 3 | 2, u8::try_from(text.len()).unwrap()];
        bytes.extend_from_slice(text.as_bytes());
        bytes
    };
    let source = [field(1, "1970-01-01T00:16:40.000Z"), field(2, "2000-01-01")].concat();
    let target = [field(1, "1970-01-01T00:33:20.000Z"), field(2, "2000-01-01")].concat();
    let clocks = AnchorClocks::for_response(Default::default(), clocks().dependency);
    let compare = |target: &[u8]| {
        context
            .compare_encoded_global(&source, target, &[], policy.global_json.as_ref(), clocks)
            .unwrap()
    };
    let passed = compare(&target);
    assert!(passed.passed(), "{:?}", passed.differences);
    assert!(
        passed
            .evaluated
            .contains(crate::value_contract::time::automatic::RULE_ID)
    );
    assert!(!passed.evaluated.contains(crate::policy::GLOBAL_JSON_ID));
    let wider = [
        field(1, "1970-01-01T00:33:20.0000Z"),
        field(2, "2000-01-01"),
    ]
    .concat();
    assert!(compare(&wider).passed());
    for changed in [
        [field(1, "1970-01-01T00:33:30.000Z"), field(2, "2000-01-01")].concat(),
        [
            field(1, "1970-01-01T00:33:20.000+00:00"),
            field(2, "2000-01-01"),
        ]
        .concat(),
        [field(1, "1970-01-01T00:33:20.000Z"), field(2, "2001-01-01")].concat(),
    ] {
        assert!(!compare(&changed).passed());
    }
}

#[test]
fn protobuf_infers_auth_for_one_logical_string_and_preserves_wire_remainder() {
    const KEY: &str = "frozen-signing-key";
    let mut context =
        NativeResponseContext::from_rules(&[], Path::new("."), Path::new(".")).unwrap();
    context.codec = Some(
        serde_yaml::from_str(
            "kind: protobuf\nfields:\n  /credential: {field_path: [1], field_type: string}\n",
        )
        .unwrap(),
    );
    let mut policy = crate::policy::parse_and_compile_policy(
        "format: traffic-policy/v3\nsignatures:\n  issuer: {kind: jwt, algorithm: HS256, key: {kind: target_env, name: KEY}}\n",
    )
    .unwrap();
    let global = policy.global_json.as_mut().unwrap();
    global.signatures = crate::policy::signatures::SignatureRegistry::for_test(
        policy.signatures.clone(),
        std::collections::BTreeMap::from([("issuer".into(), KEY.as_bytes().to_vec())]),
    );
    let response = |now: i64, key: &str, unknown: u8| {
        let jwt = crate::request_rules::tests::token(json!({"iat":now,"exp":now+60}), key);
        assert!(jwt.len() < 128);
        let mut body = vec![0x0a, u8::try_from(jwt.len()).unwrap()];
        body.extend_from_slice(jwt.as_bytes());
        body.extend([0x18, unknown]);
        body
    };
    let source = response(1_000, KEY, 1);
    let target = response(2_000, KEY, 1);
    let clocks = AnchorClocks::for_response(Default::default(), clocks().dependency);
    let compare = |context: &NativeResponseContext, target: &[u8]| {
        context
            .compare_encoded_global(&source, target, &[], Some(global), clocks)
            .unwrap()
    };

    let passed = compare(&context, &target);
    assert!(passed.passed(), "{:?}", passed.differences);
    assert!(
        passed
            .evaluated
            .contains(traffic_policy_value::auth::RULE_ID)
    );
    assert!(!compare(&context, &response(2_000, KEY, 2)).passed());
    assert!(!compare(&context, &response(2_000, "wrong-key", 1)).passed());

    let mut reencoded = source.clone();
    reencoded[1] |= 0x80;
    reencoded.insert(2, 0);
    assert!(!compare(&context, &reencoded).passed());

    let strict = global.with_fields(std::collections::BTreeMap::from([(
        "/credential".into(),
        crate::policy::GlobalField::Exact,
    )]));
    assert!(
        !context
            .compare_encoded_global(&source, &target, &[], Some(&strict), clocks)
            .unwrap()
            .passed()
    );
}

#[test]
fn protobuf_url_members_use_wire_field_paths_and_the_shared_time_contract() {
    let mut context =
        NativeResponseContext::from_rules(&[], Path::new("."), Path::new(".")).unwrap();
    let codec = |alias: &str| {
        serde_yaml::from_str(&format!(
            "kind: protobuf\nfields:\n  /{alias}: {{field_path: [7], field_type: string}}\n"
        ))
        .unwrap()
    };
    let mut policies =
        crate::policy::parse_and_compile_policy("format: traffic-policy/v3\n").unwrap();
    let settings = policies.global_json.as_mut().unwrap();
    settings.enable_positional_identities();
    let time_pair = traffic_contract::time::ClockPair {
        source: chrono::DateTime::from_timestamp(1_700_000_000, 0),
        target: chrono::DateTime::from_timestamp(1_700_001_000, 0),
    };
    let clocks = AnchorClocks::for_response(time_pair, time_pair);
    let message = |at: &str, value: &str| {
        let url = format!("https://example.test/open?opaque%2Fkey={value}&at={at}");
        let mut message = vec![0x3a, u8::try_from(url.len()).unwrap()];
        message.extend_from_slice(url.as_bytes());
        message
    };
    let source = message("1700000000.25", "source");
    let target = message("1700001000.25", "target");
    let evaluate = |context: &NativeResponseContext, target: &[u8]| {
        context
            .compare_encoded_global(&source, target, &[], Some(settings), clocks)
            .unwrap()
    };
    context.codec = Some(codec("link"));
    let compared = evaluate(&context, &target);
    assert!(compared.passed(), "{:?}", compared.differences);
    assert_eq!(compared.time_validations["builtin.time"], 1);
    assert_eq!(compared.identity_pairs().len(), 1);
    let trace = serde_json::to_value(&compared.inferences).unwrap();
    assert!(trace["entries"].as_array().unwrap().iter().any(|entry| {
        entry["rule"] == "builtin.identity"
            && entry["codec"] == "protobuf"
            && entry["pointer"] == "/7"
            && entry["member"] == "url.query:/opaque~1key"
    }));
    assert!(evaluate(&context, &source).inferences.is_empty());
    assert!(!evaluate(&context, &message("1700001002.5", "target")).passed());
    assert!(!evaluate(&context, &message("invalid", "target")).passed());
    assert!(!evaluate(&context, &message("1700001000.25", "")).passed());

    context.codec = Some(codec("renamed"));
    assert_eq!(
        compared.identity_pairs(),
        evaluate(&context, &target).identity_pairs()
    );
}
