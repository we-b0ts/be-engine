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

#[test]
fn empty_timer_evidence_dispatches_at_mismatch_and_shares_the_value_review() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, mut round, attempt) = fixture(target.path(), false);
    set_reports(&attempt, json!({}), &[])?;
    let view = |round: &Round| {
        action(&repo, round, E2eEventSessionState::Failed, &attempt).output["details"]["task"]
            .clone()
    };
    let initial = view(&round);
    assert_eq!(initial["requirement"], "policy_review_required");
    assert_eq!(initial["pending_count"], 0);
    assert_eq!(initial["timer_review"]["new_decisions"], 0);
    write_trace(&policy_inference_path(&attempt.report), &["/id"]);
    let combined = view(&round);
    assert_eq!(initial["task_id"], combined["task_id"]);
    assert_eq!(combined["pending_count"], 1);
    let evidence = &combined["timer_review"]["evidence"];
    assert!(
        submit_timer(
            &repo,
            &mut round,
            &attempt,
            &json!("stale"),
            json!({"kind":"approved"})
        )
        .is_err()
    );
    submit_timer(
        &repo,
        &mut round,
        &attempt,
        evidence,
        json!({"kind":"approved"}),
    )?;
    assert!(view(&round).get("timer_review").is_none());
    assert_eq!(view(&round)["pending_count"], 1);
    assert!(!round.workflow.has_policy_findings());
    Ok(())
}

#[test]
fn timer_review_reopens_only_for_extended_prefix_or_unseen_decisions() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, mut round, attempt) = fixture(target.path(), false);
    let mut initial = wake("refresh", 5);
    initial["wake_window"] = json!({"earliest_offset_micros":10,"latest_offset_micros":20});
    set_reports(&attempt, json!({}), std::slice::from_ref(&initial))?;
    let view = |round: &Round, attempt: &E2eEventSessionResult| {
        action(&repo, round, E2eEventSessionState::Failed, attempt).output["details"]["task"]["timer_review"].clone()
    };
    let initial_view = view(&round, &attempt);
    assert_eq!(initial_view["new_decisions"], 1);
    submit_timer(
        &repo,
        &mut round,
        &attempt,
        &initial_view["evidence"],
        json!({"kind":"approved","owner":{"scope":"startup","group":"startup"}}),
    )?;

    let mut new = retry(&attempt)?;
    set_reports(&new, json!({"inferred":[initial]}), &[])?;
    assert!(view(&round, &new).is_null());
    new.events.failure.as_mut().unwrap()["expected"]["sequence"] = json!(8);
    assert!(view(&round, &new).is_null());

    let added = wake("new-site", 5);
    set_reports(
        &new,
        json!({"inferred":[initial]}),
        std::slice::from_ref(&added),
    )?;
    let new_view = view(&round, &new);
    let changes = fs::read(new_view["changes_file"].as_str().unwrap())?;
    assert_eq!(serde_json::from_slice::<Value>(&changes)?, json!([added]));
    submit_timer(
        &repo,
        &mut round,
        &new,
        &new_view["evidence"],
        json!({"kind":"approved","owner":{"scope":"startup","group":"startup"}}),
    )?;
    assert!(view(&round, &new).is_null());

    let revised = wake("refresh", 6);
    let mut next = retry(&new)?;
    set_reports(
        &next,
        json!({"inferred":[initial],"learned":[added]}),
        std::slice::from_ref(&revised),
    )?;
    let change = view(&round, &next);
    assert_eq!(change["new_decisions"], 1);
    submit_timer(
        &repo,
        &mut round,
        &next,
        &change["evidence"],
        json!({"kind":"approved","owner":{"scope":"startup","group":"startup"}}),
    )?;
    next.events.failure.as_mut().unwrap()["expected"]["sequence"] = json!(11);
    let extended = view(&round, &next);
    assert_eq!(extended["previously_reviewed_through"], 10);
    assert_eq!(extended["new_decisions"], 0);
    Ok(())
}

#[test]
fn published_corrections_do_not_reopen_the_same_frozen_attempt() -> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, mut round, mut attempt) = fixture(target.path(), false);
    attempt.timer_plan_fingerprint = Some("frozen-plan".into());
    set_reports(&attempt, json!({}), &[wake("refresh", 5)])?;
    let seq = timer_review_sequence(&attempt);
    let pending = Pending::load(&repo.root, &round, &attempt, seq, false)?.unwrap();
    submit_timer(
        &repo,
        &mut round,
        &attempt,
        &pending.details["evidence"],
        json!({"kind":"approved","owner":{"scope":"startup","group":"startup"}}),
    )?;

    let mut published = json!(round.workflow.timer_review);
    published["configuration"] = json!("corrected-plan");
    published["delivery"] = json!({
        "attempt_id": attempt.attempt_id,
        "receipt": "accepted-receipt",
        "edits_digest": "accepted-correction",
        "corrected": true,
        "publishing": false
    });
    round.workflow.timer_review = serde_json::from_value(published)?;

    assert!(Pending::load(&repo.root, &round, &attempt, seq, false)?.is_none());
    let mut corrected = retry(&attempt)?;
    corrected.timer_plan_fingerprint = Some("corrected-plan".into());
    set_reports(&corrected, json!({}), &[wake("refresh", 5)])?;
    assert!(Pending::load(&repo.root, &round, &corrected, seq, false)?.is_some());
    Ok(())
}

#[test]
fn successful_replay_reviews_new_timer_decisions_and_skips_empty_or_already_reviewed_ones()
-> Result<()> {
    let target = tempfile::tempdir()?;
    let (repo, mut round, attempt) = fixture(target.path(), true);
    set_reports(&attempt, json!({}), &[])?;
    let view = |round: &Round| {
        action(&repo, round, E2eEventSessionState::Passed, &attempt).output["details"]["task"]["timer_review"].clone()
    };
    assert!(view(&round).is_null());
    set_reports(&attempt, json!({}), &[wake("new", 5)])?;
    let pending = view(&round);
    assert_eq!(pending["new_decisions"], 1);
    submit_timer(
        &repo,
        &mut round,
        &attempt,
        &pending["evidence"],
        json!({"kind":"approved"}),
    )?;
    assert!(view(&round).is_null());
    Ok(())
}

#[test]
fn missing_timer_registration_enters_target_repair_and_requires_a_verified_candidate() -> Result<()>
{
    let target = tempfile::tempdir()?;
    let (repo, mut round, attempt) = fixture(target.path(), false);
    set_reports(&attempt, json!({}), &[])?;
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
    let (repo, mut round, attempt) = fixture(target.path(), false);
    set_reports(&attempt, json!({}), &[])?;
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
