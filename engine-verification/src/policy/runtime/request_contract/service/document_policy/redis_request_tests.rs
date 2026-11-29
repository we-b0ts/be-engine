use bytes::Bytes;
use traffic_contract::time::ClockPair;
use traffic_policy_value::host::ValueRuleHost;
use traffic_protocol_redis::message::RequestMessage;

use super::*;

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
