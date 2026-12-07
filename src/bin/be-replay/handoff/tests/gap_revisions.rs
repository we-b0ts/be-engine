use super::*;
use std::fs;

#[test]
fn canonical_policy_repair_can_be_verified_before_lookahead_finishes() -> Result<()> {
    let target = tempfile::tempdir()?;
    let root = target.path();
    git(root, &["init", "-qb", "target"]);
    let base = commit(root, "failed Target");
    let failed = failed_attempt(1, &base);
    let mut workflow = workflow_at_failure(&failed, 9);
    workflow.set_owner(owner(9, "startup", "startup"), &base)?;
    workflow.record_policy_findings(
        root,
        &base,
        &failed,
        vec![PolicyFinding::new(
            "timer-finding".into(),
            9,
            json!({"kind":"timer_plan"}),
            "The Target needs its response deadline registered.".into(),
            PolicyDisposition::TargetDefect {
                scope: "startup".into(),
                group: "startup".into(),
            },
        )?],
    )?;
    workflow.reserve_worktrees(|| Ok(0))?;
    let assignment_id = assignment_id(&workflow, "startup");
    start_worker(&mut workflow, "startup", assignment_id);

    git(root, &["switch", "-qc", "worker"]);
    let repair = commit(root, "Fix deadline");
    let receipt = || Receipt::Fixes {
        fixes: vec![Fix {
            group: "startup".into(),
            assignment_id,
            commit: repair.clone(),
            sequences: [9].into(),
            checks: vec!["Deadline regression passed.".into()],
            policy_findings: ["timer-finding".into()].into(),
        }],
    };
    git(root, &["switch", "-q", "target"]);
    workflow.report(root, &base, Some(&failed), Some(9), None, receipt())?;
    assert!(workflow.policy_repairs_pending());
    git(root, &["merge", "--ff-only", "-q", "worker"]);
    let canonical = commit(root, "Other verified Target change");
    workflow.report(root, &canonical, Some(&failed), Some(9), None, receipt())?;
    assert!(!workflow.policy_repairs_pending());
    assert!(workflow.has_policy_findings());

    let mut retry = failed_attempt(2, &base);
    retry.events.last_sequence = Some(10);
    workflow.check_policy_findings(root, &canonical, &retry, None)?;
    assert!(workflow.has_policy_findings());
    retry.attempt_id = Uuid::from_u128(3).simple().to_string();
    retry.target_commit = Some(canonical.clone());
    workflow.check_policy_findings(root, &canonical, &retry, None)?;
    assert!(!workflow.has_policy_findings());
    Ok(())
}

#[test]
fn replay_verifies_a_gap_after_same_commit_execution_inputs_change() -> Result<()> {
    let mut failed = failed_attempt(1, BASE);
    failed.engine_revision = Some("engine".into());
    failed.target_inputs = Some("dispatch-before".into());
    let mut workflow = workflow_at_failure(&failed, 9);
    workflow.set_owner(owner(9, "startup", "startup"), BASE)?;
    workflow.reserve_worktrees(|| Ok(0))?;
    let lease = assignment_id(&workflow, "startup");
    start_worker(&mut workflow, "startup", lease);
    workflow.groups.accept_gap(Gap {
        group: "startup".into(),
        assignment_id: lease,
        sequences: [9].into(),
        evidence: "Two primary requests require an explicit dispatch boundary.".into(),
        engine_revision: failed.engine_revision.clone(),
        attempt: Some((&failed).into()),
    })?;
    let mut retry = failed.clone();
    retry.attempt_id = Uuid::from_u128(2).simple().to_string();
    retry.events.last_sequence = Some(10);
    workflow.check_replayed_failures(&retry, 11)?;
    assert!(workflow.groups.gap_for_sequence(9).is_some());
    retry.attempt_id = Uuid::from_u128(3).simple().to_string();
    retry.target_inputs = Some("dispatch-after".into());
    workflow.check_replayed_failures(&retry, 11)?;
    assert!(workflow.groups.gap_for_sequence(9).is_none());
    Ok(())
}

#[test]
fn diagnostic_crossing_admits_one_bound_formal_retry() -> Result<()> {
    let mut first = failed_attempt(1, BASE);
    first.target_image_id = Some("fixture-image".into());
    first.target_inputs = Some("fixture-inputs".into());
    first.timer_plan_fingerprint = Some("fixture-plan".into());
    let mut workflow = workflow_at_failure(&first, 9);
    workflow.set_owner(owner(9, "startup", "startup"), BASE)?;
    let mut saved = serde_json::to_value(workflow)?;
    let frozen = br#"{"inferred":[]}"#;
    saved["replay_retry"] = json!({
        "failed_attempt":attempt_uuid(&first)?,
        "diagnostic_attempt":Uuid::from_u128(42),
        "diagnostic_run_key":"diagnostic",
        "target_commit":BASE,"target_image":"fixture-image","target_inputs":"fixture-inputs",
        "timer_plan":"fixture-plan","group":"startup","seq":9,
        "frozen_timer_plan":traffic_e2e::policy_evidence::digest(frozen),
        "checks":["Diagnostic crossed the failed request with the same plan."]
    });
    let mut workflow: Workflow = serde_json::from_value(saved)?;
    assert!(workflow.diagnostic_retry_ready(&first, 9, BASE, || {
        Ok((
            first.timer_plan_fingerprint.clone(),
            "fixture-inputs".into(),
        ))
    })?);
    assert!(
        !workflow
            .diagnostic_retry_ready(&first, 9, BASE, || { Ok((None, "fixture-inputs".into())) })?
    );
    assert_eq!(
        workflow.pending_confirmation().unwrap().into_owned(),
        [9].into()
    );

    let mut next = first.clone();
    next.attempt_id = Uuid::from_u128(2).simple().to_string();
    next.events.last_sequence = Some(10);
    assert!(!workflow.diagnostic_retry_ready(&next, 9, BASE, || {
        Ok((next.timer_plan_fingerprint.clone(), "fixture-inputs".into()))
    })?);
    let target = tempfile::tempdir()?;
    next.report = target.path().join("replay-report.json");
    let plan = next
        .report
        .with_file_name(crate::event_session::timer_review::FROZEN);
    fs::write(&plan, br#"{"inferred":[{"wake_at":9}]}"#)?;
    assert!(workflow.check_replayed_failures(&next, 11)?);
    assert!(!workflow.window_ready());
    next.attempt_id = Uuid::from_u128(3).simple().to_string();
    fs::write(&plan, frozen)?;
    assert!(workflow.check_replayed_failures(&next, 11)?);
    assert!(workflow.window_ready());
    Ok(())
}

#[test]
fn an_assigned_timer_plan_fix_requires_its_exact_plan_to_cross_the_frontier() -> Result<()> {
    use traffic_e2e::execution_identity::session_timer_plan_fingerprint;
    use traffic_model::recording::{
        CaptureCoverage, MANIFEST_FILE, RECORDING_SCHEMA, SemanticInventory,
    };

    let target = tempfile::tempdir()?;
    let root = target.path();
    git(root, &["init", "-qb", "target"]);
    let base = commit(root, "initial candidate");
    let mut failed = failed_attempt(1, &base);
    failed.recording_root = root.join("recording");
    fs::create_dir(&failed.recording_root)?;
    fs::write(
        failed.recording_root.join(MANIFEST_FILE),
        serde_json::to_vec(&json!({
            "schema":RECORDING_SCHEMA, "run_id":"recording", "run_epoch":Uuid::nil(), "process_epochs":[],
            "capture_policy_identity":"fixture", "source_artifact":{"status":"unavailable","reason":"fixture"},
            "sealed":true, "capture_complete":true, "coverage":CaptureCoverage::default(),
            "records":0, "unattributed_records":0, "semantic_inventory":SemanticInventory::default(),
            "inputs":[], "files":[]
        }))?,
    )?;
    let mut workflow = workflow_at_failure(&failed, 9);
    workflow.set_owner(owner(9, "startup", "startup"), &base)?;
    workflow.record_policy_findings(
        root,
        &base,
        &failed,
        vec![PolicyFinding::new(
            "timer-finding".into(),
            9,
            json!({"kind":"timer_plan"}),
            "The recording needs its existing checkpoint boundary.".into(),
            PolicyDisposition::TargetDefect {
                scope: "startup".into(),
                group: "startup".into(),
            },
        )?],
    )?;
    workflow.reserve_worktrees(|| Ok(0))?;
    let lease = assignment_id(&workflow, "startup");
    start_worker(&mut workflow, "startup", lease);
    let receipt = || Receipt::TimerPlanFix {
        group: "startup".into(),
        assignment_id: lease,
        attempt_id: attempt_uuid(&failed).unwrap(),
        finding_id: "timer-finding".into(),
        checks: vec!["Verified the Source start and dependency boundary.".into()],
    };
    assert!(
        workflow
            .report(root, &base, Some(&failed), Some(9), None, receipt())
            .is_err()
    );
    let local = root.join(".traffic-e2e/local");
    fs::create_dir_all(&local)?;
    fs::write(local.join("timer-plan-recording.json"),
        br#"{"cases":{"session":[{"site":"fixture","stream":"4","occurrence":1,"consumed_through":0,"before_request":9}]}}"#)?;
    workflow.report(root, &base, Some(&failed), Some(9), None, receipt())?;
    assert!(!workflow.policy_repairs_pending());
    assert!(workflow.frontier_retry_covers_batch(&failed, Some(9)));
    let accepted = session_timer_plan_fingerprint(root, "recording")?;
    assert_eq!(
        workflow.timer_plan_fix_fingerprint(&failed, 9),
        accepted.as_deref()
    );

    let mut retry = failed_attempt(2, &base);
    retry.events.last_sequence = Some(10);
    retry.timer_plan_fingerprint = Some("different-plan".into());
    workflow.check_policy_findings(root, &base, &retry, Some(&failed.identity()))?;
    assert!(workflow.has_policy_findings());

    let mut retry = failed_attempt(3, &base);
    retry.timer_plan_fingerprint = accepted.clone();
    retry.events.last_sequence = Some(8);
    retry.events.expected = Some(json!({"sequence":9}));
    let mut repeated: Workflow = serde_json::from_value(serde_json::to_value(&workflow)?)?;
    repeated.check_policy_findings(root, &base, &retry, Some(&failed.identity()))?;
    assert!(repeated.policy_repairs_pending());

    retry.events.last_sequence = Some(10);
    retry.events.expected = Some(json!({"sequence":11}));
    workflow.check_policy_findings(root, &base, &retry, Some(&failed.identity()))?;
    assert!(!workflow.has_policy_findings());
    Ok(())
}

#[test]
fn an_early_failure_on_the_installed_engine_can_carry_a_later_old_gap() -> Result<()> {
    let target = tempfile::tempdir()?;
    let root = target.path();
    git(root, &["init", "-qb", "target"]);
    let base = commit(root, "initial candidate");
    let mut first = failed_attempt(1, &base);
    first.engine_revision = Some("old-engine".into());
    let mut workflow = workflow_at_failure(&first, 9);
    workflow.set_owner(owner(9, "startup", "startup"), &base)?;
    workflow
        .groups
        .reopen("startup", item("startup", &[15]), &base);
    let coverage = workflow.window.as_mut().unwrap().coverage.as_mut().unwrap();
    coverage.reopen(15);
    coverage.mark_applied([9]);
    workflow.reserve_worktrees(|| Ok(0))?;
    let assignment = assignment_id(&workflow, "startup");
    start_worker(&mut workflow, "startup", assignment);
    let gap = Receipt::EngineGap {
        group: "startup".into(),
        assignment_id: assignment,
        sequences: [15].into(),
        evidence: "The earlier engine could not execute the later request.".into(),
    };
    workflow.report(root, &base, Some(&first), Some(9), None, gap)?;

    let mut failed = failed_attempt(2, &base);
    failed.engine_revision = Some(traffic_e2e::build_info::ENGINE_FINGERPRINT.into());
    failed.events.last_sequence = Some(10);
    workflow.reuse_window(&base, attempt_uuid(&failed)?, 11, None)?;
    workflow.set_owner(owner(11, "startup", "startup"), &base)?;
    assert!(!workflow.window_ready_for_candidate(&failed));
    assert!(workflow.frontier_retry_covers_batch(&failed, Some(11)));

    let repaired = commit(root, "repair event 11");
    workflow.report(
        root,
        &base,
        Some(&failed),
        Some(11),
        None,
        fix("startup", assignment, &repaired, &[11]),
    )?;
    assert_eq!(workflow.ready_integration(Some(&failed)), Some(1));
    assert_eq!(
        workflow.pending_confirmation().unwrap().into_owned(),
        [15].into()
    );

    // An ordinary future confirmation still blocks integration.
    workflow
        .window
        .as_mut()
        .unwrap()
        .coverage
        .as_mut()
        .unwrap()
        .reopen(16);
    assert!(workflow.ready_integration(Some(&failed)).is_none());
    workflow
        .window
        .as_mut()
        .unwrap()
        .coverage
        .as_mut()
        .unwrap()
        .mark_applied([16]);
    assert_eq!(workflow.ready_integration(Some(&failed)), Some(1));

    let mut replayed = failed_attempt(3, &repaired);
    replayed.engine_revision.clone_from(&failed.engine_revision);
    replayed.events.last_sequence = Some(16);
    workflow.check_replayed_failures(&replayed, 17)?;
    assert!(workflow.groups.gap_for_sequence(15).is_none());
    assert!(workflow.window_ready());
    Ok(())
}

#[test]
fn a_late_frontier_receipt_uses_the_attempt_engine_for_retry() -> Result<()> {
    let mut attempt = failed_attempt(1, BASE);
    attempt.engine_revision = Some("failed-engine".into());
    let mut workflow = workflow_at_failure(&attempt, 9);
    workflow.set_owner(owner(9, "startup", "startup"), BASE)?;
    workflow.reserve_worktrees(|| Ok(0))?;
    let lease = assignment_id(&workflow, "startup");
    start_worker(&mut workflow, "startup", lease);
    workflow.groups.accept_gap(Gap {
        group: "startup".into(),
        assignment_id: lease,
        sequences: [9].into(),
        evidence: "Blocked on the attempt's native reply.".into(),
        engine_revision: Some("already-installed".into()),
        attempt: None,
    })?;
    assert_eq!(
        workflow
            .engine_retry_pending_gaps(&attempt, "already-installed", false)
            .unwrap(),
        Some(1)
    );
    assert_eq!(
        workflow
            .engine_retry_pending_gaps(&attempt, "failed-engine", false)
            .unwrap(),
        None
    );
    Ok(())
}

#[test]
fn an_engine_retry_can_reach_a_later_unassigned_failure_outside_the_window() -> Result<()> {
    let opening = failed_attempt(1, BASE);
    let mut workflow = workflow_at_failure(&opening, 20);
    workflow
        .window
        .as_mut()
        .unwrap()
        .coverage
        .as_mut()
        .unwrap()
        .mark_applied([20]);
    let later = failed_attempt(2, BASE);
    workflow.reuse_window(BASE, attempt_uuid(&later)?, 18, None)?;
    let mut frontier = failed_attempt(3, BASE);
    frontier.engine_revision = Some("failed-engine".into());
    workflow.reuse_window(BASE, attempt_uuid(&frontier)?, 9, None)?;
    workflow.set_owner(owner(9, "startup", "startup"), BASE)?;
    workflow.reserve_worktrees(|| Ok(0))?;
    let lease = assignment_id(&workflow, "startup");
    start_worker(&mut workflow, "startup", lease);
    workflow.groups.accept_gap(Gap {
        group: "startup".into(),
        assignment_id: lease,
        sequences: [9].into(),
        evidence: "The engine rejected a supported request.".into(),
        engine_revision: frontier.engine_revision.clone(),
        attempt: Some((&frontier).into()),
    })?;

    assert_eq!(
        workflow
            .engine_retry_pending_gaps(&frontier, "new-engine", false)
            .unwrap(),
        Some(1)
    );
    assert!(workflow.pending_confirmation().unwrap().contains(&18));
    workflow
        .owners
        .edit()
        .unwrap()
        .insert("18".into(), owner(18, "startup", "startup"));
    assert_eq!(
        workflow
            .engine_retry_pending_gaps(&frontier, "new-engine", false)
            .unwrap(),
        None
    );
    Ok(())
}

#[test]
fn a_changed_timer_plan_verifies_only_gaps_crossed_by_the_retry() -> Result<()> {
    let root = Path::new(".");
    for (before, after) in [
        (None, Some("one")),
        (Some("one"), Some("two")),
        (Some("one"), None),
    ] {
        let mut first = failed_attempt(1, BASE);
        first.engine_revision = Some("engine".into());
        first.timer_plan_fingerprint = before.map(str::to_owned);
        let mut workflow = workflow_at_failure(&first, 9);
        workflow.set_owner(owner(9, "startup", "startup"), BASE)?;
        workflow
            .groups
            .reopen("startup", item("startup", &[15]), BASE);
        workflow
            .window
            .as_mut()
            .unwrap()
            .coverage
            .as_mut()
            .unwrap()
            .reopen(15);
        workflow.reserve_worktrees(|| Ok(0))?;
        let lease = assignment_id(&workflow, "startup");
        start_worker(&mut workflow, "startup", lease);
        let gap = |sequences: BTreeSet<u64>| Receipt::EngineGap {
            group: "startup".into(),
            assignment_id: lease,
            sequences,
            evidence: "The native request is waiting for the timer.".into(),
        };
        workflow.report(root, BASE, Some(&first), Some(9), None, gap([9, 15].into()))?;
        let mut workflow: Workflow = serde_json::from_value(serde_json::to_value(workflow)?)?;
        let mut retry = failed_attempt(2, BASE);
        retry.engine_revision = first.engine_revision.clone();
        retry.timer_plan_fingerprint = first.timer_plan_fingerprint.clone();
        retry.events.last_sequence = Some(11);
        workflow.check_replayed_failures(&retry, 12)?;
        assert!(workflow.groups.gap_for_sequence(9).is_some());

        retry.attempt_id = Uuid::from_u128(3).simple().to_string();
        retry.timer_plan_fingerprint = after.map(str::to_owned);
        workflow.reuse_window(BASE, attempt_uuid(&retry)?, 12, None)?;
        assert!(workflow.check_replayed_failures(&retry, 12)?);
        assert!(workflow.groups.gap_for_sequence(9).is_none());
        assert!(workflow.groups.gap_for_sequence(15).is_some());
        assert_eq!(
            workflow.pending_confirmation().unwrap().into_owned(),
            [12, 15].into()
        );
    }
    Ok(())
}
