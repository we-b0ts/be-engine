use std::os::unix::fs::symlink;

use serde_json::{Value, json};
use tempfile::TempDir;

use super::*;

struct Fixture {
    target: TempDir,
    attempt: E2eEventSessionResult,
}

impl Fixture {
    fn new() -> Result<Self> {
        let target = tempfile::tempdir()?;
        let attempt_id = "d01f35d44c91422992bbf39fd894daab";
        let directory = traffic_e2e::internal_runtime::root(target.path())
            .join("run")
            .join("event-sessions")
            .join("source-digest")
            .join(attempt_id);
        let report = directory.join("reports/replay-report.json");
        fs::create_dir_all(report.parent().unwrap())?;
        let attempt = E2eEventSessionResult {
            run_key: "run".into(),
            attempt_id: attempt_id.into(),
            recording_root: target.path().join("recording"),
            target_commit: None,
            target_inputs: None,
            timer_plan_fingerprint: None,
            engine_revision: None,
            target_image_id: None,
            passed: false,
            events: Default::default(),
            phase: Default::default(),
            apis: Default::default(),
            cases: Default::default(),
            error: None,
            progress: directory.join("event-progress.json"),
            report,
        };
        Ok(Self { target, attempt })
    }

    fn root(&self) -> &Path {
        self.target.path()
    }

    fn write_trace(&self, live: bool, entries: &[Value], truncated: bool) -> Result<()> {
        let path = if live {
            policy_inference_preview_path(&self.attempt.report)
        } else {
            policy_inference_path(&self.attempt.report)
        };
        fs::write(
            path,
            serde_json::to_vec(&json!({ "entries": entries, "truncated": truncated }))?,
        )?;
        Ok(())
    }

    fn pending(&self, live: bool) -> Result<PendingReview> {
        PendingReview::load_unreviewed(self.root(), &self.attempt, live)?
            .context("test expects pending strategies")
    }
}

fn finding(index: usize) -> FindingDecision {
    FindingDecision {
        index,
        evidence: "a fixed field was aligned to another request".into(),
        disposition: PolicyDisposition::EngineGap { owner: None },
    }
}

fn identity(sequence: u64) -> Value {
    json!({
        "rule": "builtin.identity", "pointer": "/7", "codec": "protobuf",
        "location": "primary_response", "sequence": sequence,
    })
}

fn timestamp(sequence: u64) -> Value {
    json!({
        "rule": "builtin.time", "pointer": "/updated_at", "format": "custom_epoch",
        "codec": "json", "location": "primary_response", "sequence": sequence,
    })
}

#[test]
fn reviewed_strategies_deduplicate_across_observations() -> Result<()> {
    let fixture = Fixture::new()?;
    fixture.write_trace(false, &[identity(4), timestamp(11)], true)?;
    let review = fixture.pending(false)?;
    assert_eq!(review.count(), 2);
    assert_eq!(review.indices(), [0, 1]);
    assert!(review.truncated());
    let submission = ReviewSubmission {
        evidence: review.evidence().to_owned(),
        findings: vec![finding(1)],
        approved: vec![Approval::without_patterns(0)],
    };
    let prepared = review.prepare(&submission)?;
    assert_eq!(prepared.findings.len(), 2);
    assert!(prepared.publish(fixture.root())?);
    let reviewed: Value =
        serde_yaml::from_slice(&fs::read(fixture.root().join(REVIEWED_POLICY_PATH))?)?;
    assert_eq!(
        reviewed,
        json!({"version": 2, "codecs": {"protobuf": {"/7": [{"kind": "identity"}]}}}),
    );

    fixture.write_trace(false, &[identity(16), timestamp(21)], false)?;
    assert_eq!(fixture.pending(false)?.indices(), [1]);
    fixture.write_trace(false, &[identity(23)], false)?;
    assert!(PendingReview::load_unreviewed(fixture.root(), &fixture.attempt, false)?.is_none());
    Ok(())
}

#[test]
fn document_fields_share_a_review_across_carriers_and_keep_their_codec() -> Result<()> {
    let fixture = Fixture::new()?;
    let http = json!({
        "rule": "builtin.identity", "codec": "json", "pointer": "/host_id",
        "location": "/body", "sequence": 10,
    });
    let mut redis = http.clone();
    redis["location"] = json!("/args/1");
    redis["sequence"] = json!(29);
    let mut other_codec = identity(35);
    other_codec["pointer"] = http["pointer"].clone();
    fixture.write_trace(false, &[http, redis.clone(), other_codec], false)?;
    let review = fixture.pending(false)?;
    assert_eq!(review.indices(), [0, 2]);
    let submission = ReviewSubmission {
        evidence: review.evidence().to_owned(),
        approved: vec![Approval::without_patterns(0)],
        findings: vec![finding(2)],
    };
    assert!(review.prepare(&submission)?.publish(fixture.root())?);
    let reviewed: Value =
        serde_yaml::from_slice(&fs::read(fixture.root().join(REVIEWED_POLICY_PATH))?)?;
    assert_eq!(
        reviewed,
        json!({"version": 2, "codecs": {"json": {"/host_id": [{"kind": "identity"}]}}})
    );

    fixture.write_trace(false, &[redis], false)?;
    assert!(PendingReview::load_unreviewed(fixture.root(), &fixture.attempt, false)?.is_none());
    Ok(())
}

#[test]
fn earlier_field_approvals_reuse_the_pointer_and_root_approvals_keep_the_location() -> Result<()> {
    let fixture = Fixture::new()?;
    let root = json!({
        "rule": "builtin.identity", "codec": "json", "pointer": "", "location": "/args/3"
    });
    let mut field = identity(4);
    field.as_object_mut().unwrap().remove("sequence");
    field["patterns"] = json!("msg_[0-9]+");
    fs::write(
        fixture.root().join(REVIEWED_POLICY_PATH),
        serde_yaml::to_string(&json!({"version": 1, "strategies": [field, root]}))?,
    )?;

    let mut field = identity(19);
    field["location"] = json!("/body");
    let mut other_root = root.clone();
    other_root["location"] = json!("/args/4");
    other_root["sequence"] = json!(23);
    let entries = [field, root, other_root];
    fixture.write_trace(false, &entries, false)?;
    let review = fixture.pending(false)?;
    assert_eq!(review.indices(), [2]);
    let submission = ReviewSubmission {
        evidence: review.evidence().to_owned(),
        approved: vec![Approval::without_patterns(2)],
        findings: vec![],
    };
    assert!(review.prepare(&submission)?.publish(fixture.root())?);
    let reviewed: Value =
        serde_yaml::from_slice(&fs::read(fixture.root().join(REVIEWED_POLICY_PATH))?)?;
    assert_eq!(
        reviewed,
        json!({
            "version": 2,
            "codecs": {"protobuf": {"/7": [{"kind": "identity", "patterns": "msg_[0-9]+"}]}},
            "native": [
                {"kind": "identity", "codec": "json", "location": "/args/3"},
                {"kind": "identity", "codec": "json", "location": "/args/4"},
            ],
        })
    );
    assert!(PendingReview::load_unreviewed(fixture.root(), &fixture.attempt, false)?.is_none());
    Ok(())
}

#[test]
fn different_time_formats_share_the_field_in_the_grouped_policy() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut seconds = timestamp(12);
    seconds["format"] = json!("custom_iso");
    fixture.write_trace(false, &[timestamp(11), seconds], false)?;
    let review = fixture.pending(false)?;
    let submission = ReviewSubmission {
        evidence: review.evidence().to_owned(),
        approved: vec![Approval::without_patterns(0), Approval::without_patterns(1)],
        findings: vec![],
    };
    assert!(review.prepare(&submission)?.publish(fixture.root())?);
    let reviewed: Value =
        serde_yaml::from_slice(&fs::read(fixture.root().join(REVIEWED_POLICY_PATH))?)?;
    assert_eq!(
        reviewed["codecs"]["json"]["/updated_at"],
        json!([
            {"kind": "time", "format": "custom_epoch"},
            {"kind": "time", "format": "custom_iso"},
        ])
    );
    assert!(PendingReview::load_unreviewed(fixture.root(), &fixture.attempt, false)?.is_none());
    Ok(())
}

#[test]
fn standard_time_and_the_legacy_signing_date_skip_review() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut unix = timestamp(11);
    unix["format"] = json!("unix_seconds");
    let mut amz = timestamp(12);
    amz["format"] = json!("AmzDate");
    let header = json!({
        "rule": "builtin.http.x-amz-date", "pointer": "", "codec": "string",
        "location": "/headers/x-amz-date/0", "sequence": 13,
    });
    let mut sql_datetime = timestamp(14);
    sql_datetime["format"] = json!("sql_datetime");
    let mut sql_date = timestamp(15);
    sql_date["format"] = json!("calendar_date");
    fixture.write_trace(false, &[unix, amz, header, sql_datetime, sql_date], false)?;
    assert!(PendingReview::load_unreviewed(fixture.root(), &fixture.attempt, false)?.is_none());
    Ok(())
}

#[test]
fn redis_positions_and_url_members_keep_their_own_reusable_reviews() -> Result<()> {
    let fixture = Fixture::new()?;
    let script = "f".repeat(40);
    let redis = json!({
        "rule": "builtin.identity", "codec": "json", "pointer": "",
        "review_position": format!("redis/{script}/argv/1"),
        "location": "/args/3", "sequence": 4,
    });
    let mut same_argv = redis.clone();
    same_argv["location"] = json!("/args/2");
    same_argv["sequence"] = json!(7);
    let mut other_argv = redis.clone();
    other_argv["review_position"] = json!(format!("redis/{script}/argv/2"));
    let url = json!({
        "rule": "builtin.identity", "codec": "json", "pointer": "/link",
        "member": "url.query:/id", "location": "/body", "sequence": 12,
    });
    let mut same_query = url.clone();
    same_query["location"] = json!("/args/3");
    let mut other_query = url.clone();
    other_query["member"] = json!("url.query:/other");

    fixture.write_trace(
        false,
        &[
            redis,
            same_argv.clone(),
            other_argv,
            url,
            same_query.clone(),
            other_query,
        ],
        false,
    )?;
    let review = fixture.pending(false)?;
    assert_eq!(review.indices(), [0, 2, 3, 5]);
    let submission = serde_json::from_value(json!({
        "evidence": review.evidence(),
        "approved": [
            {"index": 0, "example": {"source": "source-id", "target": "target-id"}},
            {"index": 3, "example": {"source": "link-source", "target": "link-target"}}
        ],
        "findings": [
            {"index":2, "evidence":"Source and Target requests arrived in different orders", "disposition":{"kind":"engine_gap"}},
            {"index":5, "evidence":"Source and Target requests arrived in different orders", "disposition":{"kind":"engine_gap"}}
        ],
    }))?;
    assert!(review.prepare(&submission)?.publish(fixture.root())?);
    let reviewed = fs::read(fixture.root().join(REVIEWED_POLICY_PATH))?;
    let reviewed: serde_yaml::Value = serde_yaml::from_slice(&reviewed)?;
    let argument =
        &reviewed["redis"]["scripts"][script.as_str()]["argv"][serde_yaml::Value::from(1)][0];
    assert_eq!(argument["example"]["source"].as_str(), Some("source-id"));
    assert!(argument.get("location").is_none());
    let field = &reviewed["codecs"]["json"]["/link"][0];
    assert_eq!(field["member"].as_str(), Some("url.query:/id"));
    assert_eq!(field["example"]["target"].as_str(), Some("link-target"));
    fixture.write_trace(false, &[same_argv, same_query], false)?;
    assert!(PendingReview::load_unreviewed(fixture.root(), &fixture.attempt, false)?.is_none());
    Ok(())
}

#[test]
fn review_requires_current_evidence_and_pending_indices() -> Result<()> {
    let fixture = Fixture::new()?;
    fixture.write_trace(true, &[identity(4)], false)?;
    let preview = fixture.pending(true)?;
    assert!(
        serde_json::from_value::<ReviewSubmission>(json!({
            "evidence": preview.evidence()
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<ReviewSubmission>(json!({
            "evidence": preview.evidence(),
            "approved": [],
            "rejected": [0]
        }))
        .is_err()
    );
    assert_eq!(
        preview.inference_file(),
        policy_inference_preview_path(&fixture.attempt.report)
    );
    let mut submission = ReviewSubmission {
        evidence: preview.evidence().to_owned(),
        findings: vec![finding(0)],
        approved: vec![],
    };

    let failed = fixture.pending(false)?;
    assert_eq!(failed.evidence(), preview.evidence());
    let prepared = failed.prepare(&submission)?;
    assert_eq!(prepared.findings.len(), 1);
    assert!(!prepared.publish(fixture.root())?);

    let mut passed = fixture.attempt.clone();
    passed.passed = true;
    assert!(PendingReview::load_unreviewed(fixture.root(), &passed, false)?.is_none());
    fixture.write_trace(false, &[identity(5)], false)?;
    let final_review = fixture.pending(false)?;
    assert_eq!(
        final_review.inference_file(),
        policy_inference_path(&fixture.attempt.report)
    );
    assert!(final_review.prepare(&submission).is_err());
    let final_review = fixture.pending(false)?;
    submission.evidence = final_review.evidence().to_owned();
    submission.findings = vec![finding(1)];
    assert!(final_review.prepare(&submission).is_err());
    Ok(())
}

#[test]
fn publishing_checks_for_competing_reviewed_policy_edits() -> Result<()> {
    let fixture = Fixture::new()?;
    fixture.write_trace(false, &[timestamp(8)], false)?;
    let review = fixture.pending(false)?;
    let submission = ReviewSubmission {
        evidence: review.evidence().to_owned(),
        findings: vec![],
        approved: vec![Approval::without_patterns(0)],
    };
    let prepared = review.prepare(&submission)?;
    let path = fixture.root().join(REVIEWED_POLICY_PATH);
    let prior = b"version: 1\nstrategies: []\n";
    fs::write(&path, prior)?;
    assert!(prepared.publish(fixture.root()).is_err());
    assert_eq!(fs::read(path)?, prior);
    Ok(())
}

#[test]
fn each_new_strategy_requires_a_decision_and_only_ids_accept_patterns() -> Result<()> {
    let fixture = Fixture::new()?;
    fixture.write_trace(false, &[identity(4), timestamp(11)], false)?;
    let evidence = fixture.pending(false)?.evidence().to_owned();
    let prepare = |approved: Value, indices: &[usize]| -> Result<PreparedReview> {
        let submission = serde_json::from_value(json!({
            "evidence": evidence,
            "approved": approved,
            "findings": indices.iter().map(|index| json!({"index":index,"evidence":"a fixed field was aligned to another request","disposition":{"kind":"engine_gap"}})).collect::<Vec<_>>(),
        }))?;
        fixture.pending(false)?.prepare(&submission)
    };
    assert!(prepare(json!([]), &[]).is_err());
    assert!(prepare(json!([{"index": 0}]), &[0, 1]).is_err());
    assert!(prepare(json!([{"index": 1, "patterns": "x"}]), &[0]).is_err());
    assert!(prepare(json!([{"index": 0, "patterns": "["}]), &[1]).is_err());
    let prepared = prepare(
        json!([{"index": 0, "patterns": ["msg_[0-9]+", "thinking-[0-9]+"]}]),
        &[1],
    )?;
    assert!(prepared.publish(fixture.root())?);
    let reviewed: Value =
        serde_yaml::from_slice(&fs::read(fixture.root().join(REVIEWED_POLICY_PATH))?)?;
    assert_eq!(
        reviewed["codecs"]["protobuf"]["/7"][0]["patterns"],
        json!(["msg_[0-9]+", "thinking-[0-9]+"])
    );
    fixture.write_trace(false, &[identity(12)], false)?;
    assert!(PendingReview::load_unreviewed(fixture.root(), &fixture.attempt, false)?.is_none());
    Ok(())
}

#[test]
fn inference_artifact_cannot_link_into_another_attempt() -> Result<()> {
    let fixture = Fixture::new()?;
    let path = policy_inference_path(&fixture.attempt.report);
    let outside = fixture.root().join("outside");
    fs::create_dir(&outside)?;
    fs::write(outside.join(path.file_name().unwrap()), "{}")?;
    fs::remove_dir(path.parent().unwrap())?;
    symlink(outside, path.parent().unwrap())?;
    let error = PendingReview::load_unreviewed(fixture.root(), &fixture.attempt, false)
        .err()
        .context("expected path validation error")?;
    assert!(
        error
            .to_string()
            .contains("outside its registered Replay attempt")
    );
    Ok(())
}
