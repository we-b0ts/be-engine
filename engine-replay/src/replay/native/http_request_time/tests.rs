use super::*;
use chrono::{TimeZone, Utc};
use traffic_contract::time::ClockPair;
use traffic_protocol::{ProtocolId, connection::Endpoint};
use traffic_protocol_http::message::RequestMessage;

const HOST: &str = "s3.hj4.1.intra.weibo.com:9100";
const URI: &str = "/wegent-archives?location=";
const SOURCE_DATE: &str = "20261126T025500Z";
const TARGET_DATE: &str = "20261127T031000Z";

fn request(date: &str) -> RequestMessage {
    RequestMessage {
        observation: None,
        method: "GET".into(),
        uri: URI.into(),
        headers: [
            ("host".into(), vec![HOST.into()]),
            ("x-amz-date".into(), vec![date.into()]),
        ]
        .into(),
        body: Default::default(),
    }
}

fn clocks() -> AnchorClocks {
    AnchorClocks {
        dependency: ClockPair {
            source: Utc.with_ymd_and_hms(2026, 11, 26, 2, 55, 1).single(),
            target: Utc.with_ymd_and_hms(2026, 11, 27, 3, 10, 1).single(),
        },
        ..Default::default()
    }
}

#[test]
fn signing_date_is_independent_of_authorization() {
    let source = request(SOURCE_DATE);
    let clocks = clocks();
    let binding = binding(&source, clocks, &[]).unwrap().unwrap();
    let prepared = crate::value_extensions::prepare_message(&source, &[binding]).unwrap();
    let contracts = crate::value_extensions::strict_values();
    let compare = |target: &RequestMessage| {
        prepared
            .compare(target, clocks, contracts.metadata())
            .unwrap()
    };
    let matched = compare(&request(TARGET_DATE));
    assert!(matched.passed());
    assert!(matched.inferences.is_empty());
    assert!(!compare(&request(SOURCE_DATE)).passed());
    assert!(!compare(&request("20261127T032000Z")).passed());
    assert!(!compare(&request("20261131T031000Z")).passed());
    let mut missing = request(TARGET_DATE);
    missing.headers.remove("x-amz-date");
    assert!(!compare(&missing).passed());
    let mut repeated = request(TARGET_DATE);
    repeated
        .headers
        .get_mut("x-amz-date")
        .unwrap()
        .push(TARGET_DATE.into());
    assert!(!compare(&repeated).passed());
}

#[test]
fn signing_date_preserves_the_two_second_tolerance_at_its_wire_precision() {
    let source = request("20261129T151833Z");
    let target = request("20261129T194258Z");
    let source_observation = "2026-11-29T15:18:33.803630876Z".parse().unwrap();
    let clocks = |target: &str| AnchorClocks {
        dependency: ClockPair {
            source: Some(source_observation),
            target: Some(target.parse().unwrap()),
        },
        ..Default::default()
    };
    let observed = clocks("2026-11-29T19:43:00.863318682Z");
    let binding = binding(&source, observed, &[]).unwrap().unwrap();
    let prepared = crate::value_extensions::prepare_message(&source, &[binding]).unwrap();
    let contracts = crate::value_extensions::strict_values();
    let compare = |clocks| {
        prepared
            .compare(&target, clocks, contracts.metadata())
            .unwrap()
    };
    let matched = compare(observed);
    assert!(matched.passed());
    assert!(matched.inferences.is_empty());
    assert!(compare(clocks("2026-11-29T19:43:01.803630875Z")).passed());
    assert!(!compare(clocks("2026-11-29T19:43:01.803630876Z")).passed());
}

#[test]
fn bucket_location_matches_signing_date_and_sigv4_without_policy() {
    let endpoint = Endpoint {
        host: "s3.hj4.1.intra.weibo.com".into(),
        port: 9100,
    };
    let signed = |date: &str, credential_date: &str, signature: &str| {
        let mut message = request(date);
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential=test-key/{credential_date}/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature={signature}"
        );
        message
            .headers
            .insert("authorization".into(), vec![authorization]);
        message
    };
    let contracts = crate::value_extensions::strict_values();
    let protocol = ProtocolId::new("http");
    let record = json!({"scheme":"fake_ip_http", "response_status":200});
    let source = contracts
        .native_request_projection(
            protocol,
            &endpoint,
            Arc::new(signed(SOURCE_DATE, "20261126", &"a".repeat(64))),
            Some(&record),
        )
        .unwrap();
    let clocks = clocks();
    let binding = binding(source.as_ref(), clocks, &[]).unwrap().unwrap();
    let prepared = crate::value_extensions::prepare_message(source.as_ref(), &[binding]).unwrap();
    let compare = |target: RequestMessage| {
        let target = contracts
            .native_request_projection(protocol, &endpoint, Arc::new(target), None)
            .unwrap();
        prepared
            .compare(target.as_ref(), clocks, contracts.metadata())
            .unwrap()
            .passed()
    };
    let mut valid = signed(TARGET_DATE, "20261127", &"b".repeat(64));
    valid.headers.insert("accept".into(), vec!["*/*".into()]);
    assert!(compare(valid));
    assert!(!compare(signed(TARGET_DATE, "20261126", &"b".repeat(64))));
    assert!(!compare(signed(
        "20261127T032000Z",
        "20261127",
        &"b".repeat(64)
    )));
    let mut wrong_query = signed(TARGET_DATE, "20261127", &"b".repeat(64));
    wrong_query.uri = "/wegent-archives?location".into();
    assert!(!compare(wrong_query));
}
