use super::*;

#[test]
fn only_pre_playback_build_failure_can_advance_identical_deliveries() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    git(root, &["init", "-q"]);
    let base = commit(root, "base");
    let attempt = failed_attempt(1, &base);
    let delivered = commit(root, "fix");
    let mut failed = failed_attempt(2, &delivered);
    let mut workflow = workflow_at_failure(&attempt, 9);
    workflow.candidate = Some(Candidate {
        attempt_id: attempt_uuid(&attempt)?,
        commit: delivered.clone(),
        included_fixes: [delivered.clone()].into(),
        included_rule_plans: Default::default(),
        checks: vec!["fixture integration checks".into()],
    });
    let fixed = commit(root, "build");
    let receipt = candidate(&attempt, &fixed, &[&delivered]);
    assert!(
        workflow
            .repair_build_candidate(root, &failed, &receipt)
            .is_err()
    );
    failed.phase = traffic_e2e::E2eEventSessionPhase::Building;
    assert!(
        workflow
            .repair_build_candidate(root, &failed, &candidate(&attempt, &fixed, &[]))
            .is_err()
    );
    assert!(
        workflow
            .repair_build_candidate(root, &failed, &candidate(&attempt, &base, &[&delivered]))
            .is_err()
    );
    workflow.repair_build_candidate(root, &failed, &receipt)?;
    assert_eq!(workflow.candidate.unwrap().commit, fixed);
    Ok(())
}
