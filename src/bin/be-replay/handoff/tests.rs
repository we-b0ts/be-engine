use super::*;
use serde_json::json;
use traffic_e2e::E2eEventSessionState;

mod build_repair;
mod gap_revisions;

const BASE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn failed_attempt(id: u128, base: &str) -> E2eEventSessionResult {
    E2eEventSessionResult {
        run_key: "fixture".to_owned(),
        attempt_id: Uuid::from_u128(id).simple().to_string(),
        recording_root: "fixture".into(),
        target_commit: Some(base.to_owned()),
        target_inputs: None,
        timer_plan_fingerprint: None,
        engine_revision: None,
        target_image_id: None,
        passed: false,
        events: Default::default(),
        phase: traffic_e2e::E2eEventSessionPhase::Replaying,
        apis: Default::default(),
        cases: Default::default(),
        error: None,
        progress: "fixture-progress".into(),
        report: "fixture-report".into(),
    }
}

fn workflow_at_failure(attempt: &E2eEventSessionResult, seq: u64) -> Workflow {
    let mut workflow = Workflow::default();
    observe_fixture_window(&mut workflow, attempt, seq);
    workflow
}

fn observe_fixture_window(workflow: &mut Workflow, attempt: &E2eEventSessionResult, seq: u64) {
    workflow
        .observe_window(
            attempt.target_commit.as_deref().unwrap(),
            attempt_uuid(attempt).unwrap(),
            seq,
            traffic_e2e::session::DispatchWindow {
                from_seq: seq,
                through_seq: seq + 60,
                apis: Vec::new(),
                matches: BTreeMap::new(),
                failure_owner: None,
            },
        )
        .unwrap();
}

fn item(scope: &str, sequences: &[u64]) -> WorkItem {
    WorkItem {
        scope: scope.to_owned(),
        sequences: sequences.iter().copied().collect(),
        apis: Vec::new(),
    }
}

fn owner(seq: u64, scope: &str, group: &str) -> Ownership {
    Ownership {
        seq,
        scope: scope.to_owned(),
        group: group.to_owned(),
    }
}

fn git(root: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(root)
        .args([
            "-c",
            "user.name=Replay",
            "-c",
            "user.email=replay@example.test",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn commit(root: &Path, name: &str) -> String {
    git(root, &["commit", "--allow-empty", "-qm", name]);
    git(root, &["rev-parse", "HEAD"])
}

fn assignment_id(workflow: &Workflow, group: &str) -> Uuid {
    workflow
        .groups
        .assignments(&BTreeSet::new())
        .as_array()
        .unwrap()
        .iter()
        .find(|assignment| assignment["group"] == group)
        .unwrap()["assignment_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

fn start_worker(workflow: &mut Workflow, group: &str, assignment_id: Uuid) {
    let workers = serde_json::from_value(json!([{
        "group": group,
        "assignment_id": assignment_id,
        "agent_handle": format!("worker-{group}"),
        "state": "started",
    }]))
    .unwrap();
    workflow.groups.update_implementers(workers).unwrap();
}

fn fix(group: &str, assignment_id: Uuid, commit: &str, sequences: &[u64]) -> Receipt {
    Receipt::Fixes {
        fixes: vec![Fix {
            group: group.to_owned(),
            assignment_id,
            commit: commit.to_owned(),
            sequences: sequences.iter().copied().collect(),
            checks: vec!["fixture implementation checks".to_owned()],
            policy_findings: BTreeSet::new(),
        }],
    }
}

fn candidate(attempt: &E2eEventSessionResult, head: &str, delivered: &[&str]) -> Receipt {
    let task = Task::integration(
        &attempt.run_key,
        &attempt.attempt_id,
        delivered.len(),
        Some(9),
    );
    Receipt::Candidate {
        task_id: task.id().to_owned(),
        agent_handle: "integrator".into(),
        attempt_id: attempt_uuid(attempt).unwrap(),
        commit: head.to_owned(),
        included_fixes: delivered
            .iter()
            .map(|commit| (*commit).to_owned())
            .collect(),
        included_rule_plans: BTreeSet::new(),
        checks: vec!["fixture integration checks".to_owned()],
    }
}

#[test]
fn a_pending_fix_accepts_additional_window_sequences_at_the_same_commit() -> Result<()> {
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    git(root, &["init", "-q"]);
    let base = commit(root, "base");
    let repair = commit(root, "repair");
    let attempt = failed_attempt(1, &base);
    let group = "gateway";
    let scope = "api:/gateway";
    let mut workflow = workflow_at_failure(&attempt, 9);
    workflow
        .groups
        .enqueue(group, item(scope, &[11, 13]), &base);
    workflow.reserve_worktrees(|| Ok(1))?;
    let original = assignment_id(&workflow, group);
    start_worker(&mut workflow, group, original);
    let submit = |workflow: &mut Workflow, assignment, sequences| {
        workflow.report(
            root,
            &base,
            Some(&attempt),
            None,
            None,
            fix(group, assignment, &repair, sequences),
        )
    };
    submit(&mut workflow, original, &[11])?;
    workflow.set_owner(owner(9, scope, group), &base)?;
    assert!(submit(&mut workflow, original, &[9, 11, 99]).is_err());
    assert!(workflow.groups.pending(group, 9));
    submit(&mut workflow, original, &[9, 11, 13])?;
    assert!(workflow.window_ready());

    workflow.groups.enqueue(group, item(scope, &[17]), &base);
    workflow.reserve_worktrees(|| Ok(1))?;
    let current = assignment_id(&workflow, group);
    assert_ne!(current, original);
    start_worker(&mut workflow, group, current);
    assert!(submit(&mut workflow, original, &[17]).is_err());
    submit(&mut workflow, current, &[17])?;

    let mut workflow: Workflow = serde_json::from_value(serde_json::to_value(workflow)?)?;
    submit(&mut workflow, original, &[11])?;
    submit(&mut workflow, current, &[17])?;
    let fixes = workflow.groups.ready_fixes().collect::<Vec<_>>();
    assert_eq!(fixes.len(), 1);
    assert_eq!(fixes[0].commit, repair);
    assert_eq!(fixes[0].sequences, [9, 11, 13, 17].into());
    Ok(())
}

#[test]
fn a_reviewed_target_defect_requires_its_own_fix_even_after_a_pass() -> Result<()> {
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    git(root, &["init", "-q"]);
    let base = commit(root, "base");
    let mut attempt = failed_attempt(1, &base);
    attempt.passed = true;
    let mut workflow = Workflow::default();
    let finding_id = "fixed-config-value";
    workflow.record_policy_findings(
        root,
        &base,
        &attempt,
        vec![PolicyFinding::new(
            finding_id.into(),
            7,
            json!({"rule":"builtin.identity","pointer":"/setting"}),
            "Source and Target load different settings".into(),
            PolicyDisposition::TargetDefect {
                scope: "job:startup".into(),
                group: "gateway".into(),
            },
        )?],
    )?;
    workflow
        .groups
        .enqueue("other", item("job:other", &[23]), &base);
    workflow.retire_lookahead_work();
    assert!(!workflow.has_lookahead_work());
    workflow
        .groups
        .reopen("other", item("job:other", &[23]), &base);
    let mut slot = 0;
    workflow.reserve_worktrees(|| {
        slot += 1;
        Ok(slot)
    })?;
    let gateway = assignment_id(&workflow, "gateway");
    let other = assignment_id(&workflow, "other");
    start_worker(&mut workflow, "gateway", gateway);
    start_worker(&mut workflow, "other", other);
    let changed = commit(root, "unrelated fix");
    workflow.report(
        root,
        &changed,
        Some(&attempt),
        None,
        None,
        fix("other", other, &changed, &[23]),
    )?;
    assert!(workflow.ready_integration(None).is_none());
    let report = workflow.report(
        root,
        &changed,
        Some(&attempt),
        None,
        None,
        Receipt::Confirmed {
            group: "gateway".into(),
            assignment_id: gateway,
            sequences: [7].into(),
            format: FormatConclusion::Matches,
            request_matching: Default::default(),
        },
    );
    assert!(
        report
            .unwrap_err()
            .to_string()
            .contains("reviewed policy fix")
    );
    let repaired = commit(root, "correct the gateway setting");
    let mut delivery = fix("gateway", gateway, &repaired, &[7]);
    let Receipt::Fixes { fixes } = &mut delivery else {
        unreachable!()
    };
    fixes[0].policy_findings.insert(finding_id.into());
    workflow.report(root, &repaired, Some(&attempt), None, None, delivery)?;
    let mut candidate = Candidate {
        attempt_id: attempt_uuid(&attempt)?,
        commit: repaired.clone(),
        included_fixes: [changed].into(),
        included_rule_plans: BTreeSet::new(),
        checks: Vec::new(),
    };
    assert!(
        workflow
            .accept_candidate(root, &repaired, &attempt, None, candidate.clone())
            .unwrap_err()
            .to_string()
            .contains("reviewed Target repair")
    );
    candidate.included_fixes.insert(repaired.clone());
    workflow.accept_candidate(root, &repaired, &attempt, None, candidate)?;
    assert_eq!(workflow.candidate_commit(&attempt), Some(repaired.as_str()));
    assert!(workflow.has_policy_findings());
    Ok(())
}

#[test]
fn ownership_reuses_the_existing_group_and_only_accepts_the_current_sequence() {
    let attempt = failed_attempt(1, BASE);
    let mut workflow = workflow_at_failure(&attempt, 9);
    workflow
        .groups
        .enqueue("pipelines", item("api:POST /pipelines", &[11, 13]), BASE);
    workflow.reserve_worktrees(|| Ok(2)).unwrap();

    let lease = assignment_id(&workflow, "pipelines");
    assert!(workflow.failure_owner(9).unwrap().is_none());

    assert!(
        workflow
            .set_owner(owner(10, "job:refresh", "pipelines"), BASE)
            .is_err()
    );
    assert!(
        workflow
            .set_owner(owner(9, "refresh", "pipelines"), BASE)
            .is_err()
    );
    workflow
        .set_owner(owner(9, "job:refresh", "pipelines"), BASE)
        .unwrap();
    workflow
        .reserve_worktrees(|| panic!("reuse the assigned worktree"))
        .unwrap();
    let action = workflow.prioritize_worker_action(
        workflow.repair_action(&workflow.failure_owner(9).unwrap().unwrap()),
        E2eEventSessionState::Failed,
    );
    let mut status = json!({"action":action});
    workflow.attach_handoff(&mut status, AssignmentDetail::Full);
    assert_eq!(status["action"]["kind"], "dispatch_required");
    let assignments = status["handoff"]["assignments"].as_array().unwrap();
    assert_eq!(assignments.len(), 1);
    assert_eq!(assignments[0]["name"], "api-implementer-2");
    assert_eq!(assignments[0]["assignment_id"], lease.simple().to_string());
    let items = assignments[0]["items"].as_array().unwrap();
    assert_eq!(items[0]["sequences"], json!([11, 13]));
    assert_eq!(items[1]["scope"], "job:refresh");
    assert_eq!(items[1]["sequences"], json!([9]));
    assert!(
        workflow
            .set_owner(owner(9, "job:another", "pipelines"), BASE)
            .is_err()
    );
}

#[test]
fn candidate_requires_the_owning_groups_new_delivery_for_the_failed_sequence() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    git(root, &["init", "-q"]);
    let base = commit(root, "base");
    let attempt = failed_attempt(1, &base);
    let mut workflow = workflow_at_failure(&attempt, 9);
    workflow
        .groups
        .enqueue("pipelines", item("api:POST /pipelines", &[11, 13]), &base);
    workflow
        .set_owner(owner(9, "job:refresh", "refresh"), &base)
        .unwrap();
    let mut slots = 0..;
    workflow
        .reserve_worktrees(|| Ok(slots.next().unwrap()))
        .unwrap();
    let pipelines_id = assignment_id(&workflow, "pipelines");
    let refresh_id = assignment_id(&workflow, "refresh");
    start_worker(&mut workflow, "pipelines", pipelines_id);
    start_worker(&mut workflow, "refresh", refresh_id);

    let pipelines = commit(root, "another group");
    let mut another_round = workflow_at_failure(&attempt, 9);
    another_round
        .groups
        .enqueue("pipelines", item("api:POST /pipelines", &[11, 13]), &base);
    another_round.reserve_worktrees(|| Ok(0)).unwrap();
    assert!(
        another_round
            .report(
                root,
                &pipelines,
                Some(&attempt),
                Some(9),
                None,
                fix("pipelines", pipelines_id, &pipelines, &[9, 11]),
            )
            .is_err()
    );
    assert!(
        workflow
            .report(
                root,
                &pipelines,
                Some(&attempt),
                Some(9),
                None,
                fix("pipelines", pipelines_id, &pipelines, &[9, 11]),
            )
            .is_err()
    );
    workflow
        .report(
            root,
            &pipelines,
            Some(&attempt),
            Some(9),
            None,
            fix("pipelines", pipelines_id, &pipelines, &[11]),
        )
        .unwrap();
    workflow
        .groups
        .enqueue("refresh", item("job:refresh", &[15]), &base);
    let partial = commit(root, "another sequence");
    workflow
        .report(
            root,
            &partial,
            Some(&attempt),
            Some(9),
            None,
            fix("refresh", refresh_id, &partial, &[15]),
        )
        .unwrap();
    assert!(workflow.ready_integration(Some(&attempt)).is_none());

    let repair = commit(root, "current failed event");
    workflow
        .report(
            root,
            &repair,
            Some(&attempt),
            Some(9),
            None,
            fix("refresh", refresh_id, &repair, &[9]),
        )
        .unwrap();
    let ready = workflow.ready_integration(Some(&attempt)).unwrap();
    let task = Task::integration(&attempt.run_key, &attempt.attempt_id, ready, Some(9));
    let mut status = json!({"action":workflow.task_action(&task)});
    workflow.attach_handoff(&mut status, AssignmentDetail::Full);
    assert_eq!(status["action"]["kind"], "dispatch_task");
    assert_eq!(status["handoff"]["fixes"].as_array().unwrap().len(), 3);
    assert_eq!(
        status["handoff"]["assignments"][0]["items"][0]["sequences"],
        json!([13])
    );
    workflow
        .report(
            root,
            &repair,
            Some(&attempt),
            Some(9),
            Some(&task),
            Receipt::TaskDispatch {
                task_id: task.id().into(),
                agent_handle: "integrator".into(),
                state: DispatchState::Started,
            },
        )
        .unwrap();
    let error = workflow
        .report(
            root,
            &repair,
            Some(&attempt),
            Some(9),
            None,
            candidate(&attempt, &repair, &[&pipelines, &partial]),
        )
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("candidate must include assigned fix")
    );

    let stale = failed_attempt(2, &base);
    let receipt = candidate(&stale, &repair, &[&repair, &pipelines]);
    assert!(
        workflow
            .report(root, &repair, Some(&attempt), Some(9), None, receipt)
            .is_err()
    );
    workflow
        .report(
            root,
            &repair,
            Some(&attempt),
            Some(9),
            None,
            candidate(&attempt, &repair, &[&repair, &pipelines]),
        )
        .unwrap();
    assert_eq!(workflow.candidate_commit(&attempt), Some(repair.as_str()));

    let retry = failed_attempt(3, &repair);
    workflow
        .observe_failure(root, root, &repair, &retry, 9)
        .unwrap();
    workflow.reserve_worktrees(|| Ok(0)).unwrap();
    assert!(!workflow.has_candidate(&retry));
    assert!(workflow.groups.pending("refresh", 9));
    assert_eq!(
        workflow.repair_action(&workflow.failure_owner(9).unwrap().unwrap())["kind"],
        "implementation_required"
    );
}

#[test]
fn the_current_failure_needs_a_repair_or_demonstrated_engine_gap() {
    let mut attempt = failed_attempt(1, BASE);
    attempt.engine_revision = Some("failed-engine".into());
    let root = Path::new(".");
    let mut workflow = workflow_at_failure(&attempt, 9);
    workflow
        .set_owner(owner(9, "startup", "startup"), BASE)
        .unwrap();
    workflow.reserve_worktrees(|| Ok(1)).unwrap();
    let lease = assignment_id(&workflow, "startup");
    start_worker(&mut workflow, "startup", lease);
    assert!(
        workflow
            .report(
                root,
                BASE,
                Some(&attempt),
                Some(9),
                None,
                Receipt::Review {
                    group: "startup".into(),
                    assignment_id: lease,
                    sequences: [9].into(),
                    checks: vec!["checked".into()],
                    confirms_apis: false,
                }
            )
            .is_err()
    );
    let gap = |evidence: &str| Receipt::EngineGap {
        group: "startup".into(),
        assignment_id: lease,
        sequences: [9].into(),
        evidence: evidence.to_owned(),
    };
    assert!(
        workflow
            .report(root, BASE, Some(&attempt), Some(9), None, gap(" "))
            .is_err()
    );
    workflow
        .report(
            root,
            BASE,
            Some(&attempt),
            Some(9),
            None,
            gap("Observed rejected frame."),
        )
        .unwrap();
    let mut blocked =
        json!({"action":workflow.repair_action(&workflow.failure_owner(9).unwrap().unwrap())});
    workflow.attach_handoff(&mut blocked, AssignmentDetail::Summary);
    assert_eq!(blocked["action"]["kind"], "engine_update_required");
    assert_eq!(
        blocked["action"]["details"]["reported_engine_revision"],
        "failed-engine"
    );
    assert!(blocked["action"]["details"].get("evidence").is_none());
    assert!(blocked.get("parallel_actions").is_none());
    let mut detail = json!({"action":blocked["action"]});
    workflow.attach_handoff(&mut detail, AssignmentDetail::Full);
    assert_eq!(
        detail["handoff"]["assignments"][0]["worker_status"],
        "waiting_for_engine"
    );

    let waiting = workflow.prioritize_worker_action(
        json!({"kind":"wait_required", "query":["status"]}),
        E2eEventSessionState::Running,
    );
    let mut active = json!({"action":waiting});
    workflow.attach_handoff(&mut active, AssignmentDetail::Summary);
    assert_eq!(active["action"]["kind"], "wait_required");
    assert_eq!(active["action"]["query"], json!(["status"]));
    assert_eq!(active["parallel_actions"], blocked["parallel_actions"]);

    let retry = failed_attempt(2, BASE);
    observe_fixture_window(&mut workflow, &retry, 9);
    let action = workflow.prioritize_worker_action(
        workflow.repair_action(&workflow.failure_owner(9).unwrap().unwrap()),
        E2eEventSessionState::Failed,
    );
    let mut status = json!({"action":action});
    workflow.attach_handoff(&mut status, AssignmentDetail::Full);
    assert_eq!(status["action"]["kind"], "worker_status_required");
    assert_eq!(
        status["handoff"]["assignments"][0]["name"],
        "api-implementer-1"
    );
}

#[test]
fn an_upgraded_replay_retires_only_engine_gaps_in_its_matched_prefix() {
    let attempt = failed_attempt(1, BASE);
    let mut workflow = workflow_at_failure(&attempt, 9);
    workflow
        .set_owner(owner(9, "startup", "startup"), BASE)
        .unwrap();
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
    workflow.reserve_worktrees(|| Ok(0)).unwrap();
    let lease = assignment_id(&workflow, "startup");
    start_worker(&mut workflow, "startup", lease);
    workflow
        .groups
        .accept_gap(Gap {
            group: "startup".into(),
            assignment_id: lease,
            sequences: [9, 15].into(),
            evidence: "Source requests failed to receive their recorded responses".into(),
            engine_revision: Some("old".into()),
            attempt: None,
        })
        .unwrap();

    let mut same_engine = failed_attempt(2, BASE);
    same_engine.engine_revision = Some("old".into());
    same_engine.events.last_sequence = Some(11);
    assert!(workflow.check_replayed_failures(&same_engine, 12).unwrap());
    assert!(workflow.groups.gap_for_sequence(9).is_some());

    let mut upgraded = failed_attempt(3, BASE);
    upgraded.engine_revision = Some("upgraded".into());
    upgraded.events.last_sequence = Some(11);
    workflow
        .reuse_window(
            BASE,
            attempt_uuid(&upgraded).unwrap(),
            12,
            Some(traffic_e2e::session::WindowOwner {
                scope: "job:refresh".into(),
                group: Some("refresh".into()),
            }),
        )
        .unwrap();
    assert!(workflow.check_replayed_failures(&upgraded, 12).unwrap());
    assert!(workflow.groups.gap_for_sequence(9).is_none());
    assert!(!workflow.groups.pending("startup", 9));
    assert!(workflow.groups.gap_for_sequence(15).is_some());
    assert_eq!(
        workflow.pending_confirmation().unwrap().into_owned(),
        [12, 15].into()
    );
    assert_eq!(
        workflow.repair_action(&workflow.failure_owner(12).unwrap().unwrap())["kind"],
        "implementation_required"
    );
}

#[test]
fn a_proven_driver_exclusion_closes_an_old_gap_before_the_new_frontier() -> Result<()> {
    let attempt = failed_attempt(1, BASE);
    let mut workflow = workflow_at_failure(&attempt, 9);
    workflow.set_owner(owner(9, "startup", "startup"), BASE)?;
    workflow
        .groups
        .reopen("startup", item("startup", &[10, 15]), BASE);
    let coverage = workflow.window.as_mut().unwrap().coverage.as_mut().unwrap();
    coverage.reopen(10);
    coverage.reopen(15);
    workflow.reserve_worktrees(|| Ok(0))?;
    let lease = assignment_id(&workflow, "startup");
    start_worker(&mut workflow, "startup", lease);
    workflow.groups.accept_gap(Gap {
        group: "startup".into(),
        assignment_id: lease,
        sequences: [9, 10, 15].into(),
        evidence: "Source driver control was scheduled as business SQL".into(),
        engine_revision: Some("old".into()),
        attempt: None,
    })?;

    let directory = tempfile::tempdir()?;
    let mut retry = failed_attempt(2, BASE);
    retry.report = directory.path().join("replay-report.json");
    retry.engine_revision = Some("new".into());
    retry.events.last_sequence = Some(8);
    retry.events.expected = Some(json!({"sequence":12, "kind":"request"}));
    std::fs::write(
        &retry.report,
        serde_json::to_vec(&json!({
            "finalized":true,
            "session_dependency_exclusions":[
                {"sequence":9,"proof":"mysql_sqlalchemy_pymysql"},
                {"sequence":15,"proof":"mysql_sqlalchemy_pymysql"}
            ]
        }))?,
    )?;
    workflow.reuse_window(BASE, attempt_uuid(&retry)?, 12, None)?;
    assert!(workflow.check_replayed_failures(&retry, 12)?);
    assert!(workflow.groups.gap_for_sequence(9).is_none());
    assert!(workflow.groups.gap_for_sequence(10).is_some());
    assert!(workflow.groups.gap_for_sequence(15).is_some());
    assert_eq!(
        workflow.pending_confirmation().unwrap().into_owned(),
        [10, 12, 15].into()
    );
    Ok(())
}

#[test]
fn a_retry_reuses_the_window_and_reopens_only_the_failed_sequence() {
    use traffic_e2e::session::{DispatchWindow, WindowMatch, WindowMatchKind, WindowOwner};

    let candidate = |sequence| WindowMatch {
        kind: WindowMatchKind::PrimaryRequest,
        exchange_sequence: sequence,
        owner: Some(WindowOwner {
            scope: "api:/accounts".into(),
            group: Some("accounts".into()),
        }),
    };
    let dispatch = DispatchWindow {
        from_seq: 5,
        through_seq: 20,
        apis: Vec::new(),
        matches: [
            (12, candidate(12)),
            (17, candidate(17)),
            (
                19,
                WindowMatch {
                    kind: WindowMatchKind::DependencyRequest,
                    exchange_sequence: 19,
                    owner: None,
                },
            ),
        ]
        .into(),
        failure_owner: None,
    };
    let mut workflow = Workflow::default();
    workflow
        .observe_window(BASE, Uuid::from_u128(1), 5, dispatch)
        .unwrap();
    let task = workflow
        .lookahead_task("fixture", &failed_attempt(1, BASE).attempt_id)
        .unwrap();
    workflow.reserve_worktrees(|| Ok(0)).unwrap();
    let assignment = assignment_id(&workflow, "accounts");
    start_worker(&mut workflow, "accounts", assignment);
    workflow
        .confirm(
            serde_json::from_value(json!({
                "group":"accounts", "assignment_id":assignment,
                "sequences":[12], "format":"matches",
            }))
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        workflow.assignment_sequences(assignment, None).unwrap(),
        [17].into()
    );

    let missing = tempfile::tempdir().unwrap();
    let root = missing.path();
    for (id, seq) in [(2, 20), (3, 3), (4, 12)] {
        workflow
            .owners
            .edit()
            .unwrap()
            .insert(seq.to_string(), owner(seq, "api:/accounts", "accounts"));
        let retry = failed_attempt(id, BASE);
        workflow
            .observe_failure(root, root, BASE, &retry, seq)
            .unwrap();
        assert!(workflow.failure_observed(&retry, seq));
        assert_eq!(
            workflow
                .lookahead_task("fixture", &retry.attempt_id)
                .unwrap()
                .id(),
            task.id()
        );
        let progress = workflow.read_window_progress().unwrap();
        assert_eq!(progress["from_seq"], 5);
        assert_eq!(progress["through_seq"], 20);
        assert_eq!(
            workflow
                .pending_confirmation()
                .unwrap()
                .into_owned()
                .contains(&12),
            seq == 12
        );
    }
    assert_eq!(
        workflow.assignment_sequences(assignment, None).unwrap(),
        [3, 12, 17, 20].into()
    );

    // Above the inclusive bound, the coordinator asks Source for a fresh window.
    workflow
        .owners
        .edit()
        .unwrap()
        .insert("21".into(), owner(21, "api:/accounts", "accounts"));
    assert!(
        workflow
            .observe_failure(root, root, BASE, &failed_attempt(5, BASE), 21)
            .is_err()
    );
}

#[test]
fn a_fresh_match_closes_only_prior_unassigned_failures_outside_the_window_inventory() {
    use traffic_e2e::session::{DispatchWindow, WindowMatch, WindowMatchKind};

    let mut workflow = Workflow::default();
    workflow
        .observe_window(
            BASE,
            Uuid::from_u128(1),
            5,
            DispatchWindow {
                from_seq: 5,
                through_seq: 20,
                apis: Vec::new(),
                matches: [(
                    8,
                    WindowMatch {
                        kind: WindowMatchKind::DependencyRequest,
                        exchange_sequence: 8,
                        owner: None,
                    },
                )]
                .into(),
                failure_owner: None,
            },
        )
        .unwrap();
    workflow
        .owners
        .edit()
        .unwrap()
        .insert("7".into(), owner(7, "startup", "startup"));
    for (attempt, seq) in [(2, 7), (3, 15), (4, 12)] {
        workflow
            .reuse_window(BASE, Uuid::from_u128(attempt), seq, None)
            .unwrap();
    }
    let mut retry = failed_attempt(4, BASE);
    retry.events.last_sequence = Some(11);
    assert_eq!(
        workflow.pending_confirmation().unwrap().into_owned(),
        [5, 7, 8, 12, 15].into()
    );
    assert!(workflow.check_replayed_failures(&retry, 12).unwrap());
    assert_eq!(
        workflow.pending_confirmation().unwrap().into_owned(),
        [7, 8, 12, 15].into()
    );
    let mut restored: Workflow =
        serde_json::from_value(serde_json::to_value(workflow).unwrap()).unwrap();
    assert!(!restored.check_replayed_failures(&retry, 12).unwrap());
}

#[test]
fn migrating_a_legacy_window_reuses_its_candidate_repair_and_awaits_new_confirmations() {
    use traffic_e2e::session::{DispatchWindow, WindowMatch, WindowMatchKind};

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    git(root, &["init", "-q"]);
    let base = commit(root, "base");
    let attempt = failed_attempt(1, &base);
    let mut workflow = workflow_at_failure(&attempt, 9);
    workflow
        .set_owner(owner(9, "job:refresh", "refresh"), &base)
        .unwrap();
    workflow.reserve_worktrees(|| Ok(0)).unwrap();
    let lease = assignment_id(&workflow, "refresh");
    start_worker(&mut workflow, "refresh", lease);
    let repair = commit(root, "repair failed admission");
    workflow
        .report(
            root,
            &repair,
            Some(&attempt),
            Some(9),
            None,
            fix("refresh", lease, &repair, &[9]),
        )
        .unwrap();
    let task = Task::integration(&attempt.run_key, &attempt.attempt_id, 1, Some(9));
    workflow
        .report(
            root,
            &repair,
            Some(&attempt),
            Some(9),
            Some(&task),
            Receipt::TaskDispatch {
                task_id: task.id().into(),
                agent_handle: "integrator".into(),
                state: DispatchState::Started,
            },
        )
        .unwrap();
    workflow
        .report(
            root,
            &repair,
            Some(&attempt),
            Some(9),
            None,
            candidate(&attempt, &repair, &[&repair]),
        )
        .unwrap();
    assert_eq!(workflow.candidate_commit(&attempt), Some(repair.as_str()));

    let mut legacy = serde_json::to_value(workflow).unwrap();
    legacy["window"].as_object_mut().unwrap().remove("coverage");
    let mut restored: Workflow = serde_json::from_value(legacy).unwrap();
    assert!(!restored.failure_observed(&attempt, 9));
    assert!(!restored.has_candidate(&attempt));

    restored
        .observe_window(
            &repair,
            attempt_uuid(&attempt).unwrap(),
            9,
            DispatchWindow {
                from_seq: 9,
                through_seq: 20,
                apis: Vec::new(),
                matches: [(
                    12,
                    WindowMatch {
                        kind: WindowMatchKind::DependencyOutput,
                        exchange_sequence: 9,
                        owner: None,
                    },
                )]
                .into(),
                failure_owner: None,
            },
        )
        .unwrap();
    assert!(restored.failure_observed(&attempt, 9));
    assert!(restored.failure_was_applied(9));
    assert_eq!(
        restored
            .pending_confirmation()
            .map(std::borrow::Cow::into_owned),
        Some([12].into())
    );
    assert!(!restored.has_candidate(&attempt));

    restored.reserve_worktrees(|| Ok(0)).unwrap();
    let lease = assignment_id(&restored, "refresh");
    assert_eq!(
        restored.assignment_sequences(lease, None).unwrap(),
        [12].into()
    );
    start_worker(&mut restored, "refresh", lease);
    let confirmation = serde_json::from_value(json!({
        "kind":"confirmed", "group":"refresh", "assignment_id":lease,
        "sequences":[12], "format":"matches"
    }))
    .unwrap();
    restored
        .report(root, &repair, Some(&attempt), Some(9), None, confirmation)
        .unwrap();
    assert!(restored.window_ready());
    assert_eq!(restored.candidate_commit(&attempt), Some(repair.as_str()));
}
