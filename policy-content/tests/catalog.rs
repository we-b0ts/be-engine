use traffic_policy::PolicyRegistry;
use traffic_policy_content::body;
use traffic_policy_schema::response::{
    ProtobufFieldPath, ProtobufRepeatedElementType, ProtobufUnorderedPath, ResponseBodyCodec,
    ResponseBodyRuleMatch, ResponseBodyUnorderedPath,
};

fn rule() -> ResponseBodyRuleMatch {
    ResponseBodyRuleMatch {
        id: "source-collection".into(),
        api: "/example".into(),
        codec: ResponseBodyCodec::Protobuf,
        unordered_paths: vec![ResponseBodyUnorderedPath::Protobuf(ProtobufUnorderedPath {
            field_path: ProtobufFieldPath(vec![1]),
            display_path: "items".into(),
            element_type: ProtobufRepeatedElementType::String,
            source_evidence: "Source constructs a collection".into(),
        })],
        unordered_joined_string_paths: vec![],
        docx_timestamps: vec![],
    }
}

#[test]
fn retired_protobuf_order_rule_cannot_override_wire_order() {
    let source = b"\x0a\x01a\x0a\x01b\x10\x01";
    let target = b"\x0a\x01b\x0a\x01a\x10\x01";
    for policies in [&PolicyRegistry::default(), traffic_extensions::policies()] {
        let diagnosed = body::discover(policies, source, target).unwrap().unwrap();
        assert!(diagnosed.unordered_path_candidates.is_empty());
        assert!(!diagnosed.candidates_explain_all_differences);
        assert!(body::evaluate(policies, &rule(), source, target, Default::default()).is_err());
    }
}

#[test]
fn temporal_content_requires_the_installed_temporal_policy() {
    use traffic_policy_schema::response::{ResponseDurationUnit, ResponseTimeRule};
    let clocks = traffic_policy_content::time::RequestTimes {
        source: chrono::DateTime::from_timestamp(100, 0),
        target: chrono::DateTime::from_timestamp(100, 0),
    };
    let rule = ResponseTimeRule::Duration {
        unit: ResponseDurationUnit::Seconds,
    };
    assert!(
        traffic_policy_content::time::compare(
            &PolicyRegistry::default(),
            rule,
            &serde_json::json!(12),
            &serde_json::json!(12),
            clocks
        )
        .is_err()
    );
    assert!(
        traffic_policy_content::time::compare(
            traffic_extensions::policies(),
            rule,
            &serde_json::json!(12),
            &serde_json::json!(12),
            clocks
        )
        .is_ok()
    );
}
