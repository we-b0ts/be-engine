use super::*;

#[test]
fn trailing_slash_404_requires_exact_status_and_body_and_preserves_source() {
    let temp = tempdir().unwrap();
    let request = temp.path().join("request.json");
    let expected = temp.path().join("expected-response.json");
    let original_request = json!({"method": "GET", "uri": "/api/items/"}).to_string();
    let original_response = json!({
        "status": 404,
        "body": { "encoding": "utf8", "data": r#"{"detail":"Not Found"}"#, "truncated": false },
    })
    .to_string();
    fs::write(&request, &original_request).unwrap();
    fs::write(&expected, &original_response).unwrap();
    let policy = temp.path().join("policy.yaml");
    fs::write(&policy, "format: traffic-policy/v3\nrules: []\n").unwrap();
    let actual = temp.path().join("actual.json");
    for (status, body, passes) in [
        (404, r#"{"detail":"Not Found"}"#, true),
        (200, r#"{"detail":"Not Found"}"#, false),
        (307, r#"{"detail":"Not Found"}"#, false),
        (404, r#"{"detail":"changed"}"#, false),
    ] {
        let response = json!({
            "version": 1,
            "status": status,
            "body": { "encoding": "utf8", "data": body, "truncated": false },
        });
        fs::write(&actual, response.to_string()).unwrap();
        let report = assert_recorded_response(ResponseAssertionOptions {
            case_id: "slash".into(),
            request: request.clone(),
            expected_response: expected.clone(),
            actual_response: actual.clone(),
            policy: policy.clone(),
        })
        .unwrap();
        assert_eq!(report.passed, passes);
    }
    assert_eq!(fs::read_to_string(request).unwrap(), original_request);
    assert_eq!(fs::read_to_string(expected).unwrap(), original_response);
}
