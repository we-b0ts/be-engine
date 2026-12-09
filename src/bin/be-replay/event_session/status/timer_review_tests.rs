use super::*;
use crate::event_session::timer_review::{FROZEN, Pending};

fn set_reports(attempt: &E2eEventSessionResult, frozen: Value, decisions: &[Value]) -> Result<()> {
    fs::write(
        attempt.report.with_file_name(FROZEN),
        serde_json::to_vec(&frozen)?,
    )?;
    let mut bytes = Vec::new();
    for row in decisions {
        serde_json::to_writer(&mut bytes, row)?;
        bytes.push(b'\n');
    }
    fs::write(
        attempt
            .report
            .with_file_name("replay-report-inferred-timers.jsonl"),
        bytes,
    )?;
    Ok(())
}

fn wake(site: &str, seq: u64) -> Value {
    json!({"site":site, "stream":"refresh", "occurrence":1, "consumed_through":0, "wake_at":seq})
}

fn retry(attempt: &E2eEventSessionResult) -> Result<E2eEventSessionResult> {
    let mut next = attempt.clone();
    next.attempt_id = Uuid::new_v4().simple().to_string();
    let dir = attempt
        .progress
        .parent()
        .unwrap()
        .with_file_name(&next.attempt_id);
    fs::create_dir_all(&dir)?;
    next.report = dir.join("replay-report.json");
    next.progress = dir.join("event-progress.json");
    Ok(next)
}

fn submit_timer(
    repo: &Repository,
    round: &mut Round,
    attempt: &E2eEventSessionResult,
    evidence: &Value,
    disposition: Value,
) -> Result<()> {
    let pending = Pending::load(
        &repo.root,
        round,
        attempt,
        timer_review_sequence(attempt),
        false,
    )?
    .unwrap();
    let (checkpoint, finding) = pending.prepare(serde_json::from_value(json!({
        "evidence":evidence, "assessment":"Checked job polling code and the observed cache read sequence.", "disposition":disposition,
    }))?)?;
    round.workflow.timer_review = Some(checkpoint);
    round.workflow.record_policy_findings(
        &repo.root,
        &repo.head,
        attempt,
        finding.into_iter().collect(),
    )
}

fn report_wake(site: &str, seq: u64, stalled: bool) -> Value {
    let mut row = json!({
        "site":site, "stream":"refresh", "occurrence":1, "registered_seq":4,
        "wake_seq":seq, "wake_offset_micros":5_000
    });
    if stalled {
        row["stalled_request_micros"] = json!(100);
    }
    row
}

fn set_wakes(attempt: &mut E2eEventSessionResult, wakes: &[Value]) {
    attempt.events.failure.as_mut().unwrap()["optimistic_timer_wakes"] = json!(wakes);
}

#[test]
fn value_review_remains_required_without_related_timer_evidence() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, round, mut attempt) = fixture(target.path(), false);
    set_wakes(&mut attempt, &[report_wake("nearby", 9, false)]);
    set_reports(&attempt, json!({}), &[wake("unrelated", 10)])?;
    write_trace(&policy_inference_path(&attempt.report), &["/id"]);

    let view = action(&repo, &round, E2eEventSessionState::Failed, &attempt).output;
    let task = &view["details"]["task"];
    assert_eq!(task["requirement"], "policy_review_required");
    assert_eq!(task["pending_count"], 1);
    assert!(task.get("timer_review").is_none());
    Ok(())
}

#[test]
fn timer_review_only_collects_occurrences_linked_to_the_current_failure() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, mut round, mut attempt) = fixture(target.path(), false);
    let related = wake("blocked", 8);
    let planned = wake("planned", 10);
    let unrelated = wake("nearby", 9);
    set_wakes(
        &mut attempt,
        &[
            report_wake("nearby", 9, false),
            report_wake("blocked", 8, true),
        ],
    );
    let mut planned_wake = report_wake("planned", 10, false);
    planned_wake["planned_seq"] = json!(10);
    attempt.events.failure.as_mut().unwrap()["planned_timer_wakes"] = json!([planned_wake]);
    set_reports(
        &attempt,
        json!({"learned":[planned]}),
        &[related.clone(), unrelated.clone()],
    )?;
    write_trace(&policy_inference_path(&attempt.report), &["/id"]);

    let view = action(&repo, &round, E2eEventSessionState::Failed, &attempt).output;
    let task = &view["details"]["task"];
    assert_eq!(task["pending_count"], 1);
    let evidence = &task["timer_review"];
    assert_eq!(evidence["related_decisions"], 2);
    let changes = fs::read(evidence["changes_file"].as_str().unwrap())?;
    assert_eq!(
        serde_json::from_slice::<Value>(&changes)?,
        json!([planned, related])
    );
    let pending = Pending::load(&repo.root, &round, &attempt, Some(10), false)?.unwrap();
    let correction = serde_json::from_value(json!({
        "assessment":"Check an unrelated occurrence", "evidence":evidence["evidence"],
        "disposition":{"kind":"approved"}, "recording_id":round.recording_id,
        "corrections":[{"observed":unrelated,"wake_at":11}]
    }))?;
    let error = pending
        .stage_corrections(
            &repo.root,
            &round.recording_id,
            &attempt,
            &correction,
            Some("receipt"),
            None,
        )
        .err()
        .expect("reject a correction outside the scoped review");
    assert!(
        error
            .to_string()
            .contains("occurrence linked to the current failure")
    );
    assert!(
        submit_timer(
            &repo,
            &mut round,
            &attempt,
            &json!("stale"),
            json!({"kind":"approved"}),
        )
        .is_err()
    );
    submit_timer(
        &repo,
        &mut round,
        &attempt,
        &evidence["evidence"],
        json!({"kind":"approved"}),
    )?;
    assert!(!round.workflow.has_policy_findings());
    assert!(Pending::load(&repo.root, &round, &attempt, Some(10), false)?.is_none());

    let mut next = retry(&attempt)?;
    next.events.failure.as_mut().unwrap()["expected"]["sequence"] = json!(11);
    set_wakes(&mut next, &[report_wake("nearby", 9, false)]);
    next.events.failure.as_mut().unwrap()["planned_timer_wakes"] = json!([]);
    set_reports(&next, json!({"learned":[planned]}), &[unrelated])?;
    assert!(Pending::load(&repo.root, &round, &next, Some(11), false)?.is_none());
    Ok(())
}

#[test]
fn published_timer_correction_can_retry_before_window_confirmations() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, mut round, mut attempt) = fixture(target.path(), false);
    set_wakes(&mut attempt, &[report_wake("refresh", 10, false)]);
    set_reports(&attempt, json!({}), &[wake("refresh", 10)])?;
    let seq = timer_review_sequence(&attempt);
    let pending = Pending::load(&repo.root, &round, &attempt, seq, false)?.unwrap();
    submit_timer(
        &repo,
        &mut round,
        &attempt,
        &pending.details["evidence"],
        json!({"kind":"approved"}),
    )?;

    let local = repo.root.join(".traffic-e2e/local");
    fs::create_dir_all(&local)?;
    fs::write(local.join("timer-plan-recording.json"), br#"{"cases":{}}"#)?;
    let corrected =
        execution_identity::session_timer_plan_fingerprint(&repo.root, &round.recording_id)?;
    assert_ne!(corrected, attempt.timer_plan_fingerprint);
    let mut saved = json!(round.workflow);
    saved["timer_review"]["configuration"] = json!(corrected);
    saved["timer_review"]["delivery"] = json!({
        "attempt_id": attempt.attempt_id,
        "receipt": "accepted-receipt",
        "edits_digest": "accepted-correction",
        "corrected": true,
        "publishing": false
    });
    saved["failure"] = json!({"attempt_id":attempt.attempt_id,"seq":10});
    saved["window"] = json!({
        "from_seq":1,"through_seq":20,"coverage":{"required":[1,10,20]}
    });
    round.workflow = serde_json::from_value(saved)?;

    assert!(Pending::load(&repo.root, &round, &attempt, seq, false)?.is_none());
    let next = action(&repo, &round, E2eEventSessionState::Failed, &attempt);
    assert_eq!(
        next.output["details"]["reason"],
        "reviewed_timer_corrections"
    );
    Ok(())
}

#[test]
fn passing_replay_accepts_unseen_timer_decisions_without_review() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, round, attempt) = fixture(target.path(), true);
    let decisions = [wake("new", 5)];
    set_reports(&attempt, json!({"learned":decisions}), &decisions)?;
    assert!(Pending::load(&repo.root, &round, &attempt, Some(10), false)?.is_none());
    let view = action(&repo, &round, E2eEventSessionState::Passed, &attempt).output;
    assert!(view["details"]["task"].get("timer_review").is_none());
    Ok(())
}

#[test]
fn evidence_linked_timer_defect_requires_a_verified_target_candidate() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, mut round, mut attempt) = fixture(target.path(), false);
    set_wakes(&mut attempt, &[report_wake("refresh", 10, false)]);
    set_reports(&attempt, json!({}), &[wake("refresh", 10)])?;
    let pending = action(&repo, &round, E2eEventSessionState::Failed, &attempt);
    submit_timer(
        &repo,
        &mut round,
        &attempt,
        &pending.output["details"]["task"]["timer_review"]["evidence"],
        json!({"kind":"target_defect","scope":"job:refresh","group":"cache"}),
    )?;
    assert!(round.workflow.policy_repairs_pending());
    let mut saved = json!(round.workflow);
    let finding = saved["policy_findings"]["open"]
        .as_object_mut()
        .unwrap()
        .values_mut()
        .next()
        .unwrap();
    assert_eq!(
        finding["observation"]["inference_file"],
        json!(attempt.report.with_file_name(FROZEN))
    );
    finding["candidate"] = json!(repo.head);
    round.workflow = serde_json::from_value(saved.clone())?;
    let mut next = retry(&attempt)?;
    assert!(
        round
            .workflow
            .check_policy_findings(&repo.root, &repo.head, &next, None)?
    );
    assert!(round.workflow.policy_repairs_pending());

    round.workflow = serde_json::from_value(saved)?;
    next.events.last_sequence = Some(10);
    next.events.failure.as_mut().unwrap()["expected"]["sequence"] = json!(11);
    assert!(
        round
            .workflow
            .check_policy_findings(&repo.root, &repo.head, &next, None)?
    );
    assert!(!round.workflow.has_policy_findings());
    Ok(())
}

#[test]
fn changed_timer_plan_does_not_hide_a_ready_policy_repair() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, mut round, mut attempt) = fixture(target.path(), false);
    set_wakes(&mut attempt, &[report_wake("refresh", 10, false)]);
    set_reports(&attempt, json!({}), &[wake("refresh", 10)])?;
    let pending = action(&repo, &round, E2eEventSessionState::Failed, &attempt);
    submit_timer(
        &repo,
        &mut round,
        &attempt,
        &pending.output["details"]["task"]["timer_review"]["evidence"],
        json!({"kind":"target_defect","scope":"job:refresh","group":"cache"}),
    )?;
    let mut saved = json!(round.workflow);
    let finding_id = saved["policy_findings"]["open"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    saved["failure"] = json!({"attempt_id":attempt.attempt_id,"seq":10});
    saved["window"] = json!({
        "from_seq":10,"through_seq":10,"coverage":{"required":[10]}
    });
    saved["groups"]["fixes"] = json!([{
        "fix":{
            "group":"cache","assignment_id":Uuid::nil().simple(),
            "commit":repo.head,"sequences":[10],"checks":["verified the replay timer"],
            "policy_findings":[finding_id]
        },
        "integrated":false
    }]);
    round.workflow = serde_json::from_value(saved)?;
    let local = repo.root.join(".traffic-e2e/local");
    fs::create_dir_all(&local)?;
    fs::write(local.join("timer-plan-recording.json"), br#"{"cases":{}}"#)?;
    assert!(timer_plan_changed(&repo, &round, &attempt)?);
    assert_eq!(round.workflow.ready_integration(Some(&attempt)), Some(1));

    let next = action(&repo, &round, E2eEventSessionState::Failed, &attempt);
    assert_eq!(
        next.output["details"]["task"]["requirement"],
        "integration_required"
    );
    Ok(())
}
