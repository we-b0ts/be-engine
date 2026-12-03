use super::*;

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
        workflow.engine_retry_pending_gaps(&attempt, "already-installed"),
        Some(1)
    );
    assert_eq!(
        workflow.engine_retry_pending_gaps(&attempt, "failed-engine"),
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
