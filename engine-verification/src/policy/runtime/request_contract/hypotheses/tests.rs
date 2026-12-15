use super::*;
use serde_json::json;

const A: &str = "11111111-1111-4111-8111-111111111111";
const B: &str = "22222222-2222-4222-8222-222222222222";
#[allow(dead_code)]
const C: &str = "33333333-3333-4333-8333-333333333333";

fn runtime() -> RequestContracts {
    let mut owner = RequestContracts::default();
    owner
        .configure_compiled(Some(Arc::new(
            crate::policy::parse_and_compile_policy(
                "format: traffic-policy/v3\njson:\n  fields: {}\n",
            )
            .unwrap(),
        )))
        .unwrap();
    owner.configure_pre_match(true);
    owner.state.lock().unwrap().cases.insert(
        "case".into(),
        CaseAnchor {
            method: "POST".into(),
            path: "/jobs".into(),
            source_uri: "/jobs".into(),
            source_input_error: None,
            source_body: None,
            conditions: Default::default(),
            recorded: DateTime::from_timestamp(1700000000, 0),
            actual: DateTime::from_timestamp(1700000010, 0),
            dir: PathBuf::new(),
            dependencies_path: PathBuf::new(),
        },
    );
    owner
}

#[test]
fn hypothesis_failed_json_candidate_keeps_all_considered_leaf_rules() {
    let owner = runtime();
    let before = json!({"id":A,"old_epoch":1600000000,"time":"2023-11-14T22:13:20Z","business":1})
        .to_string();
    let after =
        json!({"id":B,"old_epoch":1600000010,"time":"not a timestamp","business":2}).to_string();
    let clocks = crate::value_contract::json::AnchorClocks {
        dependency: crate::value_contract::time::ClockPair {
            source: DateTime::from_timestamp(1700000000, 0),
            target: DateTime::from_timestamp(1700000010, 0),
        },
        ..Default::default()
    };
    let preview = crate::value_contract::hypothesis::preview_json(
        "case",
        before.as_bytes(),
        after.as_bytes(),
        owner.global_json().unwrap(),
        clocks,
    );
    assert!(owner.retain_hypothesis_preview(preview).is_none());
    let attempts = owner.hypothesis_attempts();
    assert!(attempts.iter().any(|a| a.candidate.pointer == "/time"));
    assert!(attempts.iter().any(|a| a.candidate.pointer == "/id"));
    assert!(attempts.iter().any(|a| a.candidate.pointer == "/old_epoch"));
    assert!(attempts.iter().all(|a| a.status == "rejected"));
    assert_eq!(
        attempts.iter().filter(|a| a.validation == "passed").count(),
        2
    );
    let output = serde_json::to_string(&attempts).unwrap();
    assert!(!output.contains(A) && !output.contains(B) && !output.contains("not a timestamp"));
    assert!(owner.pre_match_reports().is_empty());
}

#[tokio::test]
async fn hypothesis_journal_acknowledges_authenticated_decisions_before_delivery() {
    let temporary = tempfile::tempdir().unwrap();
    let journal = crate::policy_evidence::hypotheses::Journal::create(
        temporary.path().join("attempts.jsonl"),
        vec![7; 32],
    )
    .unwrap();
    journal
        .append(&json!({"kind":"hypothesis_attempt","status":"rejected"}))
        .unwrap();
    journal
        .append(&json!({"kind":"hypothesis_selected","attempt_id":"one"}))
        .unwrap();
    journal.wait_durable().await.unwrap();
    let manifest = journal.manifest();
    assert!(manifest.complete);
    assert_eq!(manifest.durable, 2);
    let bytes = std::fs::read_to_string(temporary.path().join(manifest.path)).unwrap();
    let rows: Vec<Value> = bytes
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1]["sequence"], 2);
    assert!(rows.iter().all(|row| {
        row["authentication"]
            .as_str()
            .is_some_and(|a| !a.is_empty())
    }));
}

#[test]
fn stopped_journal_preserves_rejected_hints_and_prevents_unsafe_delivery() {
    let temporary = tempfile::tempdir().unwrap();
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let journal = executor.block_on(async {
        crate::policy_evidence::hypotheses::Journal::create(
            temporary.path().join("stopped.jsonl"),
            vec![3; 32],
        )
        .unwrap()
    });
    drop(executor);
    let mut owner = runtime();
    owner.hypothesis_journal = Some(journal);
    let before = json!({"old_epoch":1600000000});
    let after = json!({"old_epoch":1600000010});
    let preview = crate::value_contract::hypothesis::preview_values(
        "case",
        &before,
        &after,
        owner.global_json().unwrap(),
        crate::value_contract::json::AnchorClocks {
            dependency: crate::value_contract::time::ClockPair {
                source: DateTime::from_timestamp(1700000000, 0),
                target: DateTime::from_timestamp(1700000010, 0),
            },
            ..Default::default()
        },
    );
    assert!(owner.retain_hypothesis_preview(preview).is_none());
    assert_eq!(owner.hypothesis_attempts().len(), 1);
    assert!(owner.hypothesis_coverage_error().is_some());
    assert!(owner.pre_match_reports().is_empty());
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert!(executor.block_on(owner.await_hypotheses_durable()).is_err());
    assert!(!owner.hypothesis_journal_manifest().unwrap().complete);
}

#[tokio::test]
async fn journal_cannot_acknowledge_a_missing_protected_payload() {
    let temporary = tempfile::tempdir().unwrap();
    let journal = crate::policy_evidence::hypotheses::Journal::create(
        temporary.path().join("missing-payload.jsonl"),
        vec![5; 32],
    )
    .unwrap();
    journal
        .append_with_protected_files(
            &json!({"kind":"hypothesis_witness"}),
            vec![temporary.path().join("missing-witness.jsonl")],
        )
        .unwrap();
    assert!(journal.wait_durable().await.is_err());
    let manifest = journal.manifest();
    assert_eq!(manifest.durable, 0);
    assert!(!manifest.complete);
    assert!(manifest.error.is_some());
}

#[tokio::test]
async fn later_hypotheses_must_still_persist_a_previously_published_payload_segment() {
    let temporary = tempfile::tempdir().unwrap();
    let payload = temporary.path().join("protected.jsonl");
    std::fs::write(&payload, b"protected observation\n").unwrap();
    let journal = crate::policy_evidence::hypotheses::Journal::create(
        temporary.path().join("attempts.jsonl"),
        vec![5; 32],
    )
    .unwrap();
    journal
        .append_with_protected_files(&json!({"attempt":1}), vec![payload.clone()])
        .unwrap();
    journal.wait_durable().await.unwrap();
    std::fs::remove_file(&payload).unwrap();
    journal
        .append_with_protected_files(&json!({"attempt":2}), vec![payload])
        .unwrap();
    assert!(journal.wait_durable().await.is_err());
    let manifest = journal.manifest();
    assert_eq!(manifest.durable, 1);
    assert_eq!(manifest.enqueued, 2);
    assert!(!manifest.complete);
}
