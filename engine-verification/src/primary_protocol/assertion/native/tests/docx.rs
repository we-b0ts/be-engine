use std::io::{Cursor, Write as _};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::json;
use zip::write::SimpleFileOptions;

use crate::primary_protocol::assertion::*;

fn word_package(created: &str) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let core = format!(
        "<cp:coreProperties><dcterms:created>{created}</dcterms:created></cp:coreProperties>"
    );
    for (name, body) in [
        (
            "[Content_Types].xml",
            r#"<Types><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
        ),
        ("_rels/.rels", "<Relationships/>"),
        ("word/document.xml", "<document>same</document>"),
        ("docProps/core.xml", &core),
    ] {
        zip.start_file(name, SimpleFileOptions::default()).unwrap();
        zip.write_all(body.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn compare_docx(policy: &LoadedReplayPolicy, target_time: &str) -> ResponseAssertionCaseReport {
    let capture = |created| json!({"encoding":"base64","data":STANDARD.encode(word_package(created)),"truncated":false});
    let expected = json!({
        "status": 200,
        "timestamp": "2024-01-02T03:04:05Z",
        "body": capture("2024-01-02T03:04:05Z"),
    });
    let actual = json!({
        "version": 1,
        "status": 200,
        "request_sent_at": "2024-01-02T04:04:05Z",
        "response_completed_at": "2024-01-02T04:04:05Z",
        "body": capture(target_time),
    });
    let root = policy.path.parent().unwrap();
    assert_recorded_response_with_policy(
        ResponseAssertionOptions {
            case_id: "download".into(),
            request: root.join("request.json"),
            expected_response: root.join("source.json"),
            actual_response: root.join("target.json"),
            policy: policy.path.clone(),
        },
        br#"{"method":"GET","uri":"/download","timestamp":"2024-01-02T03:04:05Z"}"#,
        &serde_json::to_vec(&expected).unwrap(),
        &serde_json::to_vec(&actual).unwrap(),
        policy,
    )
    .unwrap()
}

#[test]
fn managed_docx_response_infers_creation_time_without_policy_and_preserves_explicit_owner() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policy.yaml");
    std::fs::write(&path, "format: traffic-policy/v3\n").unwrap();
    let mut policy = load_replay_policy(&path).unwrap();

    let standalone = compare_docx(&policy, "2024-01-02T04:04:05Z");
    assert!(!standalone.passed);
    assert!(!standalone.body_diagnosis.unwrap().used_for_verdict);

    policy.use_opaque_response_values();
    let report = compare_docx(&policy, "2024-01-02T04:04:07Z");
    assert!(report.passed, "{:?}", report.differences);
    assert_eq!(report.body_codec, ResponseBodyCodec::Docx);
    assert!(report.body_diagnosis.unwrap().used_for_verdict);
    let trace = serde_json::to_value(report.inferences).unwrap();
    assert_eq!(trace["entries"][0]["rule"], "builtin.time");
    assert_eq!(
        trace["entries"][0]["pointer"],
        "docProps/core.xml#dcterms:created"
    );
    assert!(!compare_docx(&policy, "2024-01-02T04:04:08Z").passed);

    std::fs::write(
        &path,
        r#"format: traffic-policy/v3
docx:
  fields:
    - {kind: timestamp, part: docProps/core.xml, element: "dcterms:created", format: rfc3339}
api:
  GET /download:
    response:
      body: {codec: docx}
"#,
    )
    .unwrap();
    let mut explicit = load_replay_policy(&path).unwrap();
    explicit.use_opaque_response_values();
    let report = compare_docx(&explicit, "2024-01-02T04:04:05Z");
    assert!(report.passed, "{:?}", report.differences);
    assert!(report.body_diagnosis.unwrap().configured);
    assert!(report.inferences.is_empty());
}
