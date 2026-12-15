use super::*;
use serde_json::json;

struct Observations(Value);

impl EvaluationHost for Observations {
    fn facts(&self) -> Result<Value> {
        Ok(self.0.clone())
    }
}

fn evaluate(
    options: serde_json::Value,
    source: serde_json::Value,
    target: serde_json::Value,
    host: &mut dyn EvaluationHost,
) -> Evaluation {
    let policy = DynamicTimestampPolicy
        .prepare(&serde_json::from_value(options).unwrap())
        .unwrap();
    policy
        .evaluate(
            &ValuePair {
                source: &serde_json::from_value(source).unwrap(),
                target: &serde_json::from_value(target).unwrap(),
                source_path: "/event_at",
                target_path: "/event_at",
            },
            host,
        )
        .unwrap()
}

#[test]
fn without_a_limit_only_the_source_timestamp_representation_is_compared() {
    let options = json!({"format":"unix_seconds"});
    let source = json!(1_796_955_190);
    assert!(
        evaluate(
            options.clone(),
            source.clone(),
            json!(1_796_975_109),
            &mut ()
        )
        .passed()
    );
    for target in [json!("1796975109"), json!(1796975109.5), json!(null)] {
        assert!(!evaluate(options.clone(), source.clone(), target, &mut ()).passed());
    }
    let options = json!({"format":"rfc3339"});
    let source = json!("2026-12-11T02:13:10Z");
    assert!(
        evaluate(
            options.clone(),
            source.clone(),
            json!("2026-12-11T07:45:09Z"),
            &mut ()
        )
        .passed()
    );
    assert!(!evaluate(options, source, json!("2026-12-11 07:45:09"), &mut ()).passed());
}

#[test]
fn the_limit_applies_to_the_remaining_difference_after_removing_clock_offset() {
    let facts = serde_json::from_value(json!({
        "clocks":{"observation":{
            "source":"2026-12-11T02:03:17.653Z",
            "target":"2026-12-11T07:35:11.072Z",
        }}
    }))
    .unwrap();
    let mut host = Observations(facts);
    let source = json!(1_796_955_190);
    let target = json!(1_796_975_109);
    let options = json!({"format":"unix_seconds","max_difference_ms":5000});
    assert!(evaluate(options.clone(), source.clone(), target.clone(), &mut host).passed());
    assert!(!evaluate(options.clone(), source.clone(), target.clone(), &mut ()).passed());
    assert!(evaluate(options, source.clone(), source.clone(), &mut ()).passed());

    let rejected = evaluate(
        json!({"format":"unix_seconds","max_difference_ms":4999}),
        source,
        target,
        &mut host,
    );
    assert!(!rejected.passed());
    assert!(
        rejected.differences[0]
            .summary
            .contains("593.000s (Source)")
    );
    assert!(
        rejected.differences[0]
            .summary
            .contains("598.000s (Target)")
    );
    assert!(
        rejected.differences[0]
            .summary
            .contains("a difference of 5.000s")
    );
}

#[test]
fn ordinary_timestamp_diagnosis_reports_the_difference_for_manual_policy_review() {
    let source = serde_json::from_value(json!(1_796_955_190)).unwrap();
    let target = serde_json::from_value(json!(1_796_975_109)).unwrap();
    let facts = serde_json::from_value(json!({"clocks":{"observation":{
        "source":"2026-12-11T02:03:17Z","target":"2026-12-11T07:35:11Z",
    }}}))
    .unwrap();
    let findings = analysis::analyze(&AnalysisInput {
        values: Some(ValuePair {
            source: &source,
            target: &target,
            source_path: "/event_at",
            target_path: "/event_at",
        }),
        facts: &facts,
    })
    .unwrap();
    assert_eq!(findings.len(), 1);
    assert!(findings[0].summary.contains("a difference of 5.000s"));
    assert!(findings[0].hint.contains("dynamic_timestamp"));
    assert!(findings[0].proposal.is_none());
}

#[test]
fn session_milliseconds_are_bounded_without_identity_or_wall_clock_shifts() {
    let options =
        json!({"format":"unix_milliseconds", "max_difference_ms":100, "session_clock_text":true});
    let matches = |v| evaluate(options.clone(), json!("1700000000000"), v, &mut ()).passed();
    assert!(matches(json!("1700000000100")));
    assert!(matches(json!("1699999999900")));
    assert!(!matches(json!("1700000000101")));
    assert!(!matches(json!(1700000000000u64)));
    assert!(!matches(json!("170000000000x")));
    assert!(!matches(json!("1700000000")));
}
