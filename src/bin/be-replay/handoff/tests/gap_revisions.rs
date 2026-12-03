use super::*;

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
        workflow.engine_retry_pending_gaps(&attempt, "already-installed", false),
        Some(1)
    );
    assert_eq!(
        workflow.engine_retry_pending_gaps(&attempt, "failed-engine", false),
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
