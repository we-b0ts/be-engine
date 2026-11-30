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
