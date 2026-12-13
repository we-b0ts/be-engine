use bytes::Bytes;
use traffic_contract::time::ClockPair;
use traffic_policy_value::host::ValueRuleHost;
use traffic_protocol_redis::message::RequestMessage;

use super::*;

#[test]
fn reviewed_sigv4_expiry_uses_signing_time_instead_of_publish_time() -> Result<()> {
    let mut owner = RequestContracts::default();
    let policy = crate::policy::parse_and_compile_policy("format: traffic-policy/v3\n")?;
    owner.configure_compiled(Some(Arc::new(policy)))?;
    let clocks = ClockPair {
        source: Some("2026-12-03T07:34:32.813Z".parse()?),
        target: Some("2026-12-03T23:26:27.055Z".parse()?),
    };
    let clocks = AnchorClocks::for_request(ClockPair::default(), clocks, ClockPair::default());
    let request = |date: &str, expiry: &str, ttl: u32, resource: &str| -> Result<RequestMessage> {
        let url = format!(
            "https://s3.test/{resource}?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=key%2F20261203%2Fregion%2Fs3%2Faws4_request&X-Amz-Date={date}&X-Amz-Expires={ttl}&X-Amz-SignedHeaders=host&X-Amz-Signature={}",
            "a".repeat(64)
        );
        let message = serde_json::json!({
            "event":"device:sync_capabilities",
            "data":[{"plugins":[{"download_path":url,"download_url_expires_at":expiry}]}],
        });
        Ok(RequestMessage {
            observation: None,
            command: "PUBLISH".into(),
            args: [
                Bytes::from_static(b"socketio"),
                serde_json::to_vec(&message)?.into(),
            ]
            .into(),
            resp_version: 2,
            database: 0,
            username: None,
        })
    };
    let source = request(
        "20261203T073432Z",
        "2026-12-03T07:44:32.448Z",
        600,
        "plugin",
    )?;
    let valid = request(
        "20261203T232612Z",
        "2026-12-03T23:36:12.842Z",
        600,
        "plugin",
    )?;
    let prepare = |owner: &RequestContracts| {
        crate::value_extensions::prepare_message_with_policy(
            &source,
            &[],
            owner.native_request_document_policy("redis", Some(&source), clocks),
        )
    };
    assert!(
        !prepare(&owner)?
            .compare(&valid, clocks, owner.metadata())?
            .passed()
    );

    owner.reviewed_requests = Arc::new(traffic_engine_config::config::reviewed_requests::decode(
        br#"
version: 2
request_matching:
  plugin-expiry:
    kind: redis_sigv4_expiry
    channel: socketio
    when:
      /event: device:sync_capabilities
    expiry:
      path: /data/0/plugins/*/download_url_expires_at
      url_member: download_path
"#,
    )?);
    let prepared = prepare(&owner)?;
    let compared = prepared.compare(&valid, clocks, owner.metadata())?;
    assert!(compared.passed(), "{:?}", compared.differences);
    for invalid in [
        request(
            "20261203T232622Z",
            "2026-12-03T23:36:27.842Z",
            600,
            "plugin",
        )?,
        request(
            "20261203T232622Z",
            "2026-12-03T23:36:23.842Z",
            601,
            "plugin",
        )?,
        request(
            "20261203T232622Z",
            "2026-12-03T23:36:22.842Z",
            600,
            "different",
        )?,
        request("20261203T232622Z", "", 600, "plugin")?,
    ] {
        assert!(
            !prepared
                .compare(&invalid, clocks, owner.metadata())?
                .passed()
        );
    }
    Ok(())
}

#[test]
fn redis_eval_classifies_fractional_argv_timestamps_as_time() {
    let mut policy =
        crate::policy::parse_and_compile_policy("format: traffic-policy/v3\n").unwrap();
    policy
        .global_json
        .as_mut()
        .unwrap()
        .enable_positional_identities();
    let mut owner = RequestContracts::default();
    owner.configure_compiled(Some(Arc::new(policy))).unwrap();
    let times = ClockPair {
        source: chrono::DateTime::from_timestamp(1_700_000_000, 0),
        target: chrono::DateTime::from_timestamp(1_700_010_000, 0),
    };
    let clocks = AnchorClocks::for_request(times, times, Default::default());
    let request = |start: &'static str, end: &'static str, id: &'static str| RequestMessage {
        observation: None,
        command: "EVAL".to_owned(),
        args: [
            Bytes::from_static(b"return {ARGV[1],ARGV[2],ARGV[3]}"),
            Bytes::from_static(b"1"),
            Bytes::from_static(b"queue:one"),
            Bytes::from_static(start.as_bytes()),
            Bytes::from_static(end.as_bytes()),
            Bytes::from_static(id.as_bytes()),
        ]
        .into(),
        resp_version: 2,
        database: 0,
        username: None,
    };
    let source = request("1699999999.999628", "1700000004.999628", "source");
    let prepared = crate::value_extensions::prepare_message_with_policy(
        &source,
        &[],
        owner.document_policy(clocks),
    )
    .unwrap();
    let compare = |start, end| {
        prepared
            .compare(&request(start, end, "target"), clocks, owner.metadata())
            .unwrap()
    };
    let compared = compare("1700010000.0001", "1700010005.0001");
    assert!(compared.passed(), "{:?}", compared.differences);
    assert_eq!(compared.time_validations["builtin.time"], 2);
    assert_eq!(compared.identity_pairs().len(), 1);
    assert!(!compare("1700010000.0001", "1700010007.5").passed());
    let trace = serde_json::to_value(&compared.inferences).unwrap();
    let entries = trace["entries"].as_array().unwrap();
    for (index, argv) in [(3, 1), (4, 2), (5, 3)] {
        let entry = entries
            .iter()
            .find(|entry| entry["location"] == format!("/args/{index}"))
            .unwrap();
        assert!(
            entry["review_position"]
                .as_str()
                .unwrap()
                .ends_with(&format!("/argv/{argv}"))
        );
        if argv <= 2 {
            assert_eq!(entry["rule"], "builtin.time");
            assert_eq!(entry["format"], "unix_seconds");
        }
    }
}

#[test]
fn redis_eval_compares_rust_fractional_epoch_spelling_under_time_rules() -> Result<()> {
    let policy = crate::policy::parse_and_compile_policy("format: traffic-policy/v3\n")?;
    let mut owner = RequestContracts::default();
    owner.configure_compiled(Some(Arc::new(policy)))?;
    let times = ClockPair {
        source: chrono::DateTime::from_timestamp(1_796_355_078, 959_268_049),
        target: chrono::DateTime::from_timestamp(1_796_661_250, 457_150_000),
    };
    let clocks = AnchorClocks::for_request(times, times, Default::default());
    let request = |now: &'static str, until: &'static str, limit: &'static str| RequestMessage {
        observation: None,
        command: "EVAL".into(),
        args: [
            "return {ARGV[1],ARGV[2],ARGV[3]}",
            "1",
            "queue:one",
            now,
            until,
            limit,
        ]
        .into_iter()
        .map(|text| Bytes::from_static(text.as_bytes()))
        .collect(),
        resp_version: 2,
        database: 0,
        username: None,
    };
    let source = request("1796355078.9588573", "1796355083.9588573", "4");
    let prepared = crate::value_extensions::prepare_message_with_policy(
        &source,
        &[],
        owner.native_request_document_policy("redis", Some(&source), clocks),
    )?;
    let compare = |until, limit| {
        prepared.compare(
            &request("1796661250.4570313", until, limit),
            clocks,
            owner.metadata(),
        )
    };
    let compared = compare("1796661255.4570313", "4")?;
    assert!(compared.passed(), "{:?}", compared.differences);
    assert_eq!(compared.time_validations["builtin.time"], 2);
    assert!(!compare("1796661261.4570313", "4")?.passed());
    assert!(!compare("1796661255.4570313", "5")?.passed());
    Ok(())
}

#[test]
fn reviewed_hash_fields_bind_only_selected_names_and_keep_values_exact() -> Result<()> {
    use traffic_engine_config::config::reviewed_requests::decode;
    let mut owner = RequestContracts::default();
    owner.configure_compiled(Some(Arc::new(crate::policy::parse_and_compile_policy(
        "format: traffic-policy/v3\n",
    )?)))?;
    owner.reviewed_requests = Arc::new(decode(
        br#"
version: 2
request_matching:
  items:
    kind: redis_hash_field
    key_prefix: 'index:'
    field_prefix: 'item:'
    identity: {kind: identity, prefix: obj_, format: {hex: 4}}
"#,
    )?);
    let clocks =
        AnchorClocks::for_request(Default::default(), Default::default(), Default::default());
    let request = |command: &str, args: &[&str]| RequestMessage {
        observation: None,
        command: command.into(),
        args: args
            .iter()
            .map(|s| Bytes::copy_from_slice(s.as_bytes()))
            .collect(),
        resp_version: 2,
        database: 0,
        username: None,
    };
    let source = request(
        "HSET",
        &[
            "index:a",
            "item:obj_aaaa",
            "item:obj_0001",
            "item:other",
            "7",
        ],
    );
    let bindings = owner.additional_request_bindings(&source)?;
    assert_eq!(bindings.len(), 1);
    let prepared = crate::value_extensions::prepare_message_with_policy(
        &source,
        &bindings,
        owner.native_request_document_policy("redis", Some(&source), clocks),
    )?;
    let compare = |name, value| {
        prepared.compare(
            &request("HSET", &["index:a", name, value, "item:other", "7"]),
            clocks,
            owner.metadata(),
        )
    };
    let matched = compare("item:obj_bbbb", "item:obj_0001")?;
    assert!(matched.passed());
    assert_eq!(matched.identity_pairs().len(), 1);
    assert!(!compare("item:obj_bbbb", "item:obj_0002")?.passed());
    assert!(!compare("else:obj_bbbb", "item:obj_0001").is_ok_and(|result| result.passed()));
    for (command, key, expected) in [
        ("HMGET", "index:a", 2),
        ("HMGET", "unknown", 0),
        ("RPUSH", "index:a", 0),
    ] {
        let source = request(command, &[key, "item:obj_aaaa", "item:obj_bbbb"]);
        assert_eq!(owner.additional_request_bindings(&source)?.len(), expected);
    }
    Ok(())
}
