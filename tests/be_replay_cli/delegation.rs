use super::*;

#[tokio::test]
async fn a_rejected_frontier_owner_is_rerouted_to_a_new_analyst() {
    let target = tempfile::tempdir().unwrap();
    let root = target.path();
    configure(root);
    seal_events(&recording_dir(root)).await;
    let failed = run_attempt_with_invalid_source(
        root,
        &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
    );
    publish_mismatch(failed.clone(), 5);
    let original = register_task(root, &assignments(root), "first-analyst");
    successful(plan(
        root,
        bind_delivery(
            json!({"ownership":{"seq":5,"scope":"startup","group":"startup"}}),
            &original,
        ),
    ));
    register_implementers(root);

    let workers = assignments(root);
    let worker = group(&workers, "startup");
    let mut rejection = json!({
        "kind":"ownership_rejected", "seq":5, "attempt_id":failed["attempt_id"],
        "group":"startup", "assignment_id":worker["assignment_id"],
        "evidence":"The sealed Source caller and its dependency belong to a different job."
    });
    rejection["seq"] = json!(7);
    assert!(!report(root, rejection.clone()).status.success());
    rejection["seq"] = json!(5);

    let dispatch = successful(report(root, rejection.clone()));
    assert_dispatch(&dispatch, "ownership_required", "issue-analyst");
    assert_ne!(
        dispatch["handoff"]["workflow_action"]["details"]["task"]["task_id"],
        original["handoff"]["workflow_action"]["details"]["task"]["task_id"]
    );
    assert_eq!(
        dispatch["handoff"]["workflow_action"]["details"]["task"]["previous_owner"]["group"],
        "startup"
    );
    assert_eq!(
        dispatch["handoff"]["workflow_action"]["details"]["task"]["ownership_evidence"],
        rejection["evidence"]
    );
    assert_eq!(
        successful(report(root, rejection))["action"],
        dispatch["action"]
    );

    let analyst = register_task(root, &dispatch, "correcting-analyst");
    let reroute = json!({"ownership":{"seq":5,"scope":"startup","group":"corrected"}});
    assert!(
        !plan(root, bind_delivery(reroute.clone(), &original))
            .status
            .success()
    );
    successful(plan(root, bind_delivery(reroute, &analyst)));
    assert!(
        !report(root, window_confirmation(worker, &[5]))
            .status
            .success()
    );
    let rerouted = assignments(root);
    assert_eq!(rerouted["action"]["kind"], "dispatch_agent");
    assert_eq!(
        group(&rerouted, "corrected")["items"][0]["sequences"],
        json!([5, 7])
    );
}

pub(super) fn assert_dispatch(state: &Value, requirement: &str, role: &str) {
    assert_eq!(state["action"]["kind"], "dispatch_agent");
    assert_eq!(state["action"]["role"], role);
    assert_eq!(
        state["action"]["task_type"],
        match requirement {
            "ownership_required" => "event-ownership",
            "integration_required" => "integration",
            "api_grouping_required" => "api-grouping",
            "lookahead_ownership_required" => "lookahead-ownership",
            "policy_review_required" if state["action"]["task_type"] == "timer-review" =>
                "timer-review",
            "policy_review_required" => "policy-review",
            _ => panic!("unknown task {requirement}"),
        }
    );
    assert_eq!(state["action"]["next"]["when"], "agent_handle_received");
}

pub(super) fn register_task(root: &Path, dispatch: &Value, handle: &str) -> Value {
    let reported = successful(report(root, dispatch_receipt(dispatch, handle, "started")));
    let task = &reported["handoff"]["workflow_action"]["details"]["task"];
    assert_eq!(task["agent_handle"], handle);
    assert_eq!(task["task_id"], dispatch["action"]["task_id"]);
    assert_coordinator_task(task);
    reported
}

fn assert_coordinator_task(task: &Value) {
    for field in [
        "input_query",
        "role_reference",
        "register_command",
        "submit_command",
    ] {
        assert!(task.get(field).is_none(), "unexpected task field {field}");
    }
}

pub(super) fn bind_delivery(mut delivery: Value, state: &Value) -> Value {
    let task = &state["handoff"]["workflow_action"]["details"]["task"];
    assert!(task["task_id"].is_string());
    delivery["task_id"] = task["task_id"].clone();
    delivery["agent_handle"] = task["agent_handle"].clone();
    delivery
}

fn dispatch_receipt(state: &Value, handle: &str, update: &str) -> Value {
    if update == "started"
        && state["action"]["role"] != "api-implementer"
        && state["action"]["kind"] == "dispatch_agent"
    {
        let mut receipt = state["action"]["next"]["receipt"].clone();
        receipt["agent_handle"] = json!(handle);
        return receipt;
    }
    json!({"kind":"task_dispatch", "task_id":state["handoff"]["workflow_action"]["details"]["task"]["task_id"],
        "agent_handle":handle, "state":update})
}

fn candidate(attempt: &Value, head: &str, included: &[&str]) -> Value {
    json!({"kind":"candidate","attempt_id":attempt["attempt_id"],"commit":head,
        "included_fixes":included})
}

fn confirmation(worker: &Value, file: &str) -> Value {
    json!({
        "kind":"confirmed", "group":worker["group"], "assignment_id":worker["assignment_id"],
        "sequences_file":file, "format":"matches"
    })
}

#[tokio::test]
async fn a_session_rule_plan_repairs_a_failure_through_the_integration_candidate() {
    session_rule_plan_repairs_a_failure("").await;
}

#[tokio::test]
async fn a_nested_target_can_register_and_apply_session_rule_plans() {
    session_rule_plan_repairs_a_failure("backend-rs-intra").await;
}

async fn session_rule_plan_repairs_a_failure(target_subdirectory: &str) {
    let target = tempfile::tempdir().unwrap();
    let integration = tempfile::tempdir().unwrap();
    let target_root = target.path().join(target_subdirectory);
    let root = target_root.as_path();
    configure_target(root, target.path());
    fs::write(root.join(".traffic-e2e/apis.yaml"), "fixture: [/items/*]\n").unwrap();
    commit_catalog(root);
    let recording = recording_dir(root);
    seal_events_with_apis(
        &recording,
        &[
            (800, "GET", "/items/1"),
            (900, "GET", "/items/2"),
            (1000, "GET", "/items/3"),
        ],
    )
    .await;
    let attempt = run_attempt_with_invalid_source(
        root,
        &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
    );
    publish_mismatch_with_deferred(&attempt, 8, &[9, 10]);
    register_implementers(root);
    let assigned = assignments(root);
    let worker = group(&assigned, "fixture");
    fs::write(recording.join("confirmed.seq"), "8\n").unwrap();
    assert!(
        !report(root, confirmation(worker, "confirmed.seq"))
            .status
            .success()
    );

    let delivery = tempfile::tempdir().unwrap();
    let proposal = delivery.path().join("proposal.json");
    let sequences = delivery.path().join("rule.seq");
    let policy = delivery.path().join("policy.yaml");
    let fragment = "format: traffic-policy/v3\njson:\n  fields:\n    /fixture_at: {kind: time, formats: [unix_seconds]}\n";
    fs::write(&policy, fragment).unwrap();
    fs::write(&proposal, serde_json::to_vec(&json!({
        "group":"fixture", "assignment_id":worker["assignment_id"],
        "sequences_file":"rule.seq", "proposal_file":"policy.yaml",
        "source_evidence":{"source":"src/fixture.rs:7", "fact":"The handler emits the current time in Unix seconds."},
        "checks":["Verified the handler uses the current clock"]
    })).unwrap()).unwrap();
    let register = ["rule", "plan", "--file", proposal.to_str().unwrap()];
    fs::write(&sequences, "11\n").unwrap();
    assert!(!command(root, &register).status.success());
    fs::write(&sequences, "8\n").unwrap();
    let plan_output = successful(command(root, &register));
    assert_eq!(successful(command(root, &register)), plan_output);
    let plan_id = plan_output["rule_plan"]["id"].as_str().unwrap();

    assert_eq!(assignments(root)["action"], Value::Null);
    assert!(!command(root, &["run"]).status.success());
    fs::write(&policy, fragment.replace("fixture_at", "other_at")).unwrap();
    fs::write(&sequences, "9\n").unwrap();
    let next_plan = successful(command(root, &register));
    let next_plan_id = next_plan["rule_plan"]["id"].as_str().unwrap();
    fs::write(recording.join("confirmed.seq"), "10\n").unwrap();
    successful(report(root, confirmation(worker, "confirmed.seq")));
    let pending = assignments(root);
    assert_dispatch(&pending, "integration_required", "code-integrator");
    assert_eq!(pending["handoff"]["rule_plans"][0]["id"], plan_id);
    assert_eq!(pending["handoff"]["rule_plans"][1]["id"], next_plan_id);
    let registered = register_task(root, &pending, "fixture-integrator");
    let task = registered["handoff"]["workflow_action"]["details"]["task"]["task_id"]
        .as_str()
        .unwrap();
    let apply = |worktree: &Path| {
        command(
            root,
            &[
                "rule",
                "apply",
                "--worktree",
                worktree.to_str().unwrap(),
                "--task-id",
                task,
                "--agent-handle",
                "fixture-integrator",
                "--plan-id",
                plan_id,
                next_plan_id,
            ],
        )
    };
    let policy_path = ".traffic-e2e/policy.yaml";
    let original = fs::read(root.join(policy_path)).unwrap();
    assert!(!apply(root).status.success());
    let worktree = integration.path().join("candidate");
    git(
        root,
        &[
            "worktree",
            "add",
            "--detach",
            worktree.to_str().unwrap(),
            "HEAD",
        ],
    );
    assert_eq!(successful(apply(&worktree))["changed"], true);
    assert_eq!(successful(apply(&worktree))["changed"], false);
    assert_eq!(fs::read(root.join(policy_path)).unwrap(), original);

    let integration_target = worktree.join(target_subdirectory);
    git(&integration_target, &["add", policy_path]);
    git(
        &integration_target,
        &["commit", "-qm", "apply reviewed rule"],
    );
    let commit = git(&worktree, &["rev-parse", "HEAD"]);
    git(root, &["merge", "--ff-only", &commit]);
    let mut delivery = bind_delivery(
        json!({
            "kind":"candidate", "attempt_id":attempt["attempt_id"], "commit":commit,
            "included_fixes":[], "included_rule_plans":[plan_id]
        }),
        &registered,
    );
    assert!(!report(root, delivery.clone()).status.success());
    delivery["included_rule_plans"] = json!([plan_id, next_plan_id]);
    assert_eq!(
        successful(report(root, delivery))["action"]["kind"],
        "advance_required"
    );
}

#[tokio::test]
async fn first_replay_requires_initial_cases_and_integrated_repairs() {
    let target = tempfile::tempdir().unwrap();
    let root = target.path();
    configure(root);
    let catalog = root.join(".traffic-e2e/apis.yaml");
    fs::write(&catalog, "users: [/users/*]\n").unwrap();
    git(root, &["add", ".traffic-e2e/apis.yaml"]);
    git(root, &["commit", "-qm", "existing catalog"]);
    let recording = recording_dir(root);
    seal_events_with_apis(
        &recording,
        &[
            (800, "GET", "/users/1"),
            (900, "GET", "/users/2"),
            (1000, "POST", "/new"),
        ],
    )
    .await;

    let inventory = successful(command(root, &["apis", "--recording-run-id", RECORDING_ID]));
    assert_eq!(inventory["apis"][0]["requests"], 2);
    assert_eq!(inventory["apis"][0]["group"], "users");
    assert!(inventory["apis"][1].get("case_pattern").is_none());

    let preflight = confirm_recording(root);
    assert_dispatch(&preflight, "api_grouping_required", "issue-analyst");
    let task = &preflight["handoff"]["workflow_action"]["details"]["task"];
    assert_eq!(
        *task,
        json!({"task_id":task["task_id"],"requirement":"api_grouping_required",
            "role":"issue-analyst","ungrouped_apis":1})
    );
    assert_eq!(
        preflight["action"]["query"],
        json!(["task", task["task_id"]])
    );
    assert!(preflight["session"].is_null());
    assert_eq!(
        successful(command(root, &["status"]))["action"],
        preflight["action"]
    );
    let missing = successful(command(root, &["apis", "--ungrouped"]));
    assert_eq!(missing["apis"].as_array().unwrap().len(), 1);
    assert_eq!(missing["apis"][0]["api"], "POST /new");
    let blocked = gated_run_status(root);
    assert_eq!(blocked["action"], preflight["action"]);
    assert!(blocked["session"].is_null());
    let new = json!({"api":"POST /new","case_pattern":"/new","group":"new-api"});
    let mut early = bind_delivery(json!({"apis":[new]}), &preflight);
    early["agent_handle"] = json!("fixture-analyst");
    assert!(!plan(root, early.clone()).status.success());
    let mut stale = dispatch_receipt(&preflight, "fixture-analyst", "started");
    stale["task_id"] = json!("stale-task-id");
    assert!(!report(root, stale).status.success());
    let first = register_task(root, &preflight, "fixture-analyst");
    assert_eq!(
        successful(command(root, &["status"]))["action"],
        first["action"]
    );
    assert_eq!(bind_delivery(json!({"apis":[new]}), &first), early);
    let repeated = register_task(root, &preflight, "fixture-analyst");
    assert_eq!(repeated["action"], first["action"]);
    assert!(
        !report(
            root,
            dispatch_receipt(&first, "different-analyst", "started")
        )
        .status
        .success()
    );
    let blocked = gated_run_status(root);
    assert_eq!(blocked["action"], first["action"]);
    assert!(blocked["session"].is_null());
    let redispatch = successful(report(
        root,
        dispatch_receipt(&first, "fixture-analyst", "exited"),
    ));
    assert_eq!(
        redispatch["action"]["task_id"],
        preflight["action"]["task_id"]
    );
    assert_ne!(redispatch["action_cursor"], preflight["action_cursor"]);
    let awaiting = register_task(root, &redispatch, "replacement-analyst");
    assert!(!plan(root, early).status.success());
    assert!(
        !report(root, dispatch_receipt(&first, "fixture-analyst", "exited"))
            .status
            .success()
    );

    let known = json!({"api":"GET /users/*","case_pattern":"/users/*","group":"users"});
    assert!(
        !plan(root, bind_delivery(json!({"apis":[known]}), &awaiting))
            .status
            .success()
    );
    assert!(
        !plan(root, bind_delivery(json!({"apis":[known,new]}), &awaiting))
            .status
            .success()
    );
    assert_eq!(fs::read_to_string(&catalog).unwrap(), "users: [/users/*]\n");
    fs::create_dir_all(root.join(".traffic-e2e/local/rewrite-worktrees/api-implementer-0"))
        .unwrap();
    let reviewed = successful(plan(root, bind_delivery(json!({"apis":[new]}), &awaiting)));
    assert_eq!(reviewed["action"]["kind"], "configuration_commit_required");
    assert_eq!(
        reviewed["action"]["details"]["files"],
        json!([".traffic-e2e/apis.yaml"])
    );
    assert!(reviewed["handoff"]["assignments"].is_null());
    assert!(!command(root, &["run"]).status.success());
    assert_eq!(
        successful(command(root, &["status"]))["action"],
        reviewed["action"]
    );
    commit_catalog(root);
    let assigned = assignments(root);
    let worker = group(&assigned, "new-api");
    assert_eq!(worker["name"], "api-implementer-1");
    assert_eq!(worker["base_commit"], git(root, &["rev-parse", "HEAD"]));
    assert_eq!(worker["items"][0]["scope"], "api:/new");
    assert_eq!(assigned["case_review"]["cases"], 2);
    assert!(register_implementers(root)["action"].is_null());
    successful(report(
        root,
        window_confirmation(group(&assigned, "users"), &[8]),
    ));
    let branch = git(root, &["branch", "--show-current"]);
    let fix = fixture_fix(root, "worker-api", "new.rs", &branch);
    let integration = successful(report(root, delivery(worker, &fix, 10)));
    assert_dispatch(&integration, "integration_required", "code-integrator");
    let task_id = integration["action"]["task_id"].as_str().unwrap();
    let details = successful(command(root, &["task", task_id]));
    let template = &details["task"]["guide"]["candidate"];
    assert_eq!(template["task_id"], task_id);
    assert_eq!(template["included_fixes"], json!([fix]));
    assert!(template["attempt_id"].is_string());
    let attempt = json!({"attempt_id":integration["handoff"]["workflow_action"]["details"]["task"]["attempt_id"]});
    assert_eq!(template["attempt_id"], attempt["attempt_id"]);
    let candidate = candidate(&attempt, &fix, &[&fix]);
    let mut unregistered = bind_delivery(candidate.clone(), &integration);
    unregistered["agent_handle"] = json!("fixture-integrator");
    git(root, &["merge", "--ff-only", &fix]);
    assert!(!report(root, unregistered.clone()).status.success());
    let registered = register_task(root, &integration, "fixture-integrator");
    let ready = successful(command(root, &["status"]));
    assert_eq!(ready["action"], registered["action"]);
    assert!(gated_run_status(root)["session"].is_null());
    let bound = bind_delivery(candidate, &registered);
    assert_eq!(bound, unregistered);
    let mut invalid = bound.clone();
    invalid["checks"] = json!([" "]);
    assert!(!report(root, invalid).status.success());
    assert_eq!(
        successful(report(root, bound.clone()))["action"]["kind"],
        "advance_required"
    );
    let mut retried = bound;
    retried["checks"] = json!([]);
    assert_eq!(
        successful(report(root, retried))["action"]["kind"],
        "advance_required"
    );

    let verified = run_as_passed(run_attempt_with_invalid_source(root, &["run"]), 2);
    let status = successful(command(root, &["status"]));
    assert_eq!(status["state"], "pre_final");
    assert_status_attempt(&status, &json!({"session":verified}));
    assert_eq!(status["action"]["task_type"], "pre-final");
    seal_events_with_apis(
        &recording.with_file_name(OTHER_RECORDING_ID),
        &[(800, "POST", "/new")],
    )
    .await;
    let switched = successful(command(root, &["switch-recording-id", OTHER_RECORDING_ID]));
    assert_eq!(switched["action"]["kind"], "dispatch_agent");
}

#[tokio::test]
async fn case_dispatch_only_reopens_evidence_owners_even_across_minutes() {
    use traffic_e2e::session::case_dispatch;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    fs::write(
        root.join(".traffic-e2e/apis.yaml"),
        "items: [/items/*]\nstatus: [/status]\nfar: [/far]\n",
    )
    .unwrap();
    let recording = recording_dir(root);
    seal_events_with_apis(
        &recording,
        &[
            (800, "GET", "/items/first"),
            (59_000_000, "GET", "/items/same-window"),
            (60_000_800, "GET", "/status"),
            (60_000_801, "GET", "/items/next-window"),
            (60_000_802, "GET", "/items/second-in-window"),
            (120_000_800, "GET", "/far"),
        ],
    )
    .await;
    let dispatch = |frontier, findings| {
        case_dispatch(
            root,
            &recording,
            frontier,
            &findings,
            &root.join("report.json"),
            None,
        )
        .unwrap()
        .cases
        .into_iter()
        .map(|case| case.request_seq)
        .collect::<Vec<_>>()
    };
    assert_eq!(dispatch(8, [8].into()), [8]);
    assert_eq!(dispatch(9, [9].into()), [9]);
    assert_eq!(dispatch(10, [8, 10, 12].into()), [8, 10, 12]);
    assert_eq!(dispatch(13, [13].into()), [13]);
}

#[tokio::test]
async fn window_requires_every_group_confirmation_and_repair_before_replay() {
    let target = tempfile::tempdir().unwrap();
    let root = target.path();
    configure(root);
    fs::write(
        root.join(".traffic-e2e/apis.yaml"),
        "users: [/users/*]\nbatch: [/users/me]\nlater: [/outside]\n",
    )
    .unwrap();
    git(root, &["add", ".traffic-e2e/apis.yaml"]);
    git(root, &["commit", "-qm", "recorded catalog"]);
    let recording = recording_dir(root);
    seal_event_fixture(
        &recording,
        &[
            (800, "GET", "/users/1"),
            (900, "GET", "/users/me"),
            (950, "GET", "/users/me"),
            (60_000_700, "GET", "/outside"),
        ],
        &[],
        true,
    )
    .await;
    git(root, &["switch", "-qc", "codex/replay/fixture"]);
    let selected = successful(command(root, &["switch-recording-id", RECORDING_ID]));
    assert_eq!(selected["action"]["kind"], "dispatch_agent");

    let initial = run_attempt_with_invalid_source(root, &["run"]);
    publish_mismatch_with_deferred(&initial, 5, &[8, 9, 11]);
    let status = || assignments(root);
    assert_eq!(status()["action"]["role"], "api-implementer");
    register_implementers(root);
    let failed = status();
    assert_eq!(failed["failure"]["seq"], 5);
    assert_dispatch(&failed, "ownership_required", "issue-analyst");
    let ownership = &failed["handoff"]["workflow_action"]["details"]["task"];
    assert_eq!(ownership["seq"], 5);
    assert_eq!(ownership["attempt_id"], initial["attempt_id"]);
    assert_eq!(
        failed["handoff"]["assignments"].as_array().unwrap().len(),
        3
    );
    assert_eq!(group(&failed, "users")["items"][0]["sequences"], json!([8]));
    assert_eq!(group(&failed, "batch")["items"][0]["sequences"], json!([9]));
    assert!(!command(root, &["run"]).status.success());
    assert_eq!(
        group(&failed, "later")["items"][0]["sequences"],
        json!([11])
    );
    assert_eq!(failed["handoff"]["window"]["api_cases"]["total"], 3);
    let awaiting = register_task(root, &failed, "fixture-analyst");
    assert!(
        !plan(
            root,
            bind_delivery(
                json!({"ownership":{"seq":3,"scope":"job:sync_users","group":"sync"}}),
                &awaiting
            ),
        )
        .status
        .success()
    );

    let assigned = successful(plan(
        root,
        bind_delivery(
            json!({"ownership":{"seq":5,
        "scope":"job:sync_users","group":"sync"}}),
            &awaiting,
        ),
    ));
    assert_eq!(assigned["action"]["kind"], "dispatch_agent");
    let assigned = status();
    assert_eq!(
        group(&assigned, "sync")["items"][0]["sequences"],
        json!([5, 7])
    );
    assert_eq!(
        group(&assigned, "users")["worktree"],
        group(&failed, "users")["worktree"]
    );
    assert_eq!(register_implementers(root)["action"], Value::Null);

    let branch = git(root, &["branch", "--show-current"]);
    let job_fix = fixture_fix(root, "worker-job", "job.txt", &branch);
    let users_fix = fixture_fix(root, "worker-users", "users.txt", &branch);
    let mut stale = delivery(group(&assigned, "users"), &users_fix, 8);
    stale["fixes"][0]["assignment_id"] = json!(uuid::Uuid::new_v4());
    assert!(!report(root, stale).status.success());
    assert_eq!(
        successful(report(
            root,
            delivery(group(&assigned, "users"), &users_fix, 8)
        ))["action"],
        Value::Null
    );
    assert!(!command(root, &["run"]).status.success());
    let waiting = successful(report(
        root,
        delivery(group(&assigned, "sync"), &job_fix, 5),
    ));
    assert_eq!(waiting["action"], Value::Null);
    assert!(!command(root, &["run"]).status.success());

    let file = "confirmed.seq";
    let path = recording.join(file);
    fs::write(&path, "7\n").unwrap();
    let batch_worker = group(&assigned, "batch");
    assert!(
        !report(root, confirmation(batch_worker, file))
            .status
            .success()
    );
    let confirmed = confirmation(group(&assigned, "sync"), file);
    successful(report(root, confirmed.clone()));
    successful(report(root, confirmed));
    assert!(!command(root, &["run"]).status.success());

    fs::write(&path, "9\n").unwrap();
    let route_review = json!({"kind":"review", "group":batch_worker["group"],
        "assignment_id":batch_worker["assignment_id"], "sequences_file":file,
        "checks":["Route is registered"]});
    assert!(!report(root, route_review).status.success());
    let waiting_for_case = successful(report(root, confirmation(batch_worker, file)));
    assert_eq!(
        waiting_for_case["handoff"]["window"]["pending_confirmations"],
        1
    );
    assert_eq!(
        waiting_for_case["handoff"]["window"]["api_cases"]["pending"],
        1
    );
    assert!(waiting_for_case["action"].is_null());
    assert!(!command(root, &["run"]).status.success());
    let later = group(&assigned, "later");
    assert!(
        !report(root, window_confirmation(later, &[11, 12, 13]))
            .status
            .success()
    );
    let partial = successful(report(root, window_confirmation(later, &[12, 13])));
    assert_eq!(partial["handoff"]["window"]["api_cases"]["pending"], 1);
    assert!(partial["action"].is_null());
    let ready = successful(report(root, window_confirmation(later, &[11, 14])));
    assert_eq!(ready["handoff"]["window"]["api_cases"]["pending"], 0);
    assert_dispatch(&ready, "integration_required", "code-integrator");
    assert_eq!(
        ready["handoff"]["workflow_action"]["details"]["task"]["ready_fixes"],
        2
    );
    assert_eq!(ready["handoff"]["fixes"].as_array().unwrap().len(), 2);
    assert!(ready["handoff"]["assignments"].is_null());
    assert_eq!(status()["handoff"]["fixes"].as_array().unwrap().len(), 2);
    let integrator = register_task(root, &ready, "fixture-integrator");
    git(root, &["merge", "--ff-only", &job_fix]);
    let awaiting_candidate = assignments(root);
    assert_eq!(
        awaiting_candidate["handoff"]["workflow_action"]["details"]["task"],
        integrator["handoff"]["workflow_action"]["details"]["task"]
    );
    git(root, &["merge", "--no-edit", &users_fix]);
    let head = git(root, &["rev-parse", "HEAD"]);
    let incomplete = bind_delivery(candidate(&initial, &head, &[&job_fix]), &integrator);
    assert!(!report(root, incomplete).status.success());
    assert!(!command(root, &["run"]).status.success());
    let published = successful(report(
        root,
        bind_delivery(
            candidate(&initial, &head, &[&job_fix, &users_fix]),
            &integrator,
        ),
    ));
    assert_eq!(published["action"]["kind"], "advance_required");

    let next = run_attempt_with_invalid_source(root, &["run"]);
    publish_mismatch(next.clone(), 8);
    let retry = status();
    assert_eq!(retry["action"]["kind"], "dispatch_agent");
    assert_eq!(retry["handoff"]["window"]["from_seq"], 8);
    assert_eq!(retry["handoff"]["window"]["through_seq"], 8);
    assert_eq!(retry["handoff"]["window"]["pending_confirmations"], 1);
    assert_eq!(retry["handoff"]["assignments"].as_array().unwrap().len(), 1);
    assert_eq!(group(&retry, "users")["items"][0]["sequences"], json!([8]));
    register_implementers(root);
    let next_fix = fixture_fix(root, "worker-next", "users-next.txt", &branch);
    successful(report(root, delivery(group(&retry, "users"), &next_fix, 8)));
    let promoted = status();
    assert_dispatch(&promoted, "integration_required", "code-integrator");
    assert_eq!(promoted["handoff"]["fixes"][0]["commit"], next_fix);
    let new_integrator = register_task(root, &promoted, "next-integrator");
    let obsolete_candidate =
        bind_delivery(candidate(&initial, &job_fix, &[&job_fix]), &new_integrator);
    let rejected = report(root, obsolete_candidate);
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("candidate refers to a stale attempt")
    );

    seal_events(&recording.with_file_name(OTHER_RECORDING_ID)).await;
    let switched = successful(command(root, &["switch-recording-id", OTHER_RECORDING_ID]));
    assert_eq!(switched["state"], "not_started");
    assert!(
        !report(
            root,
            dispatch_receipt(&new_integrator, "next-integrator", "started")
        )
        .status
        .success()
    );
    let restored = successful(command(root, &["switch-recording-id", RECORDING_ID]));
    assert_dispatch(&restored, "integration_required", "code-integrator");
    assert_eq!(
        restored["action"]["task_id"],
        new_integrator["handoff"]["workflow_action"]["details"]["task"]["task_id"]
    );
    let restored = status();
    assert_eq!(restored["handoff"]["fixes"], promoted["handoff"]["fixes"]);

    let integrator = register_task(root, &restored, "restored-integrator");
    git(root, &["merge", "--ff-only", &next_fix]);
    successful(report(
        root,
        bind_delivery(candidate(&next, &next_fix, &[&next_fix]), &integrator),
    ));
    let later = run_attempt_with_invalid_source(root, &["run"]);
    publish_mismatch(later, 11);
    let following_window = status();
    assert_eq!(following_window["handoff"]["window"]["from_seq"], 11);
    assert!(
        following_window["handoff"]["window"]["through_seq"]
            .as_u64()
            .unwrap()
            > 10
    );
    assert_eq!(
        following_window["handoff"]["window"]["pending_confirmations"],
        1
    );
    assert_eq!(
        group(&following_window, "later")["items"][0]["sequences"],
        json!([11])
    );
}

#[tokio::test]
async fn lookahead_delegates_unowned_matches_and_validates_sequence_files() {
    let target = tempfile::tempdir().unwrap();
    let root = target.path();
    configure(root);
    fs::write(root.join(".traffic-e2e/apis.yaml"), "users: [/users/*]\n").unwrap();
    commit_catalog(root);
    let recording = recording_dir(root);
    seal_events_for_window(
        &recording,
        &[(800, "GET", "/users/1"), (900, "PATCH", "/users/2")],
        &[1_000, 60_000_400],
    )
    .await;
    git(root, &["switch", "-qc", "codex/replay/fixture"]);
    successful(command(root, &["switch-recording-id", RECORDING_ID]));
    let initial = run_attempt_with_invalid_source(root, &["run"]);
    publish_mismatch_with_deferred(&initial, 2, &[5, 8, 9, 10]);
    register_implementers(root);

    let dispatch = assignments(root);
    assert_dispatch(&dispatch, "lookahead_ownership_required", "issue-analyst");
    let task = &dispatch["handoff"]["workflow_action"]["details"]["task"];
    assert_eq!(task["from_seq"], 2);
    assert_eq!(task["through_seq"], 11);
    assert_eq!(task["sequence_count"], 2);
    let worker = group(&dispatch, "users");
    let id = worker["assignment_id"].as_str().unwrap();
    let items = worker["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["scope"], "api:/users/*");
    let read_sequences = |args: &[&str]| {
        let result = command(root, args);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap()
    };
    let owned = [
        "sequences",
        "--assignment-id",
        id,
        "--scope",
        "api:/users/*",
    ];
    assert_eq!(read_sequences(&owned), "8\n9\n");
    let unowned = ["sequences", "--task-id", task["task_id"].as_str().unwrap()];
    assert_eq!(read_sequences(&unowned), "5\n10\n");

    let analyst = register_task(root, &dispatch, "lookahead-analyst");
    register_implementers(root);
    let claim = json!({"kind":"claim", "group":"users", "assignment_id":id, "scope":"api:/users/*",
        "request_seq":8, "sequences_file":"claim.seq", "evidence":"Source call path."});
    fs::write(recording.join("claim.seq"), "9\n10\n").unwrap();
    let rejected = report(root, claim.clone());
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("seq 9 is not an unowned dependency")
    );
    fs::write(recording.join("claim.seq"), "5\n").unwrap();
    let rejected = report(root, claim.clone());
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("seq 5 must follow"));
    fs::write(recording.join("claim.seq"), "10\n").unwrap();
    successful(report(root, claim));
    assert_eq!(read_sequences(&owned), "8\n9\n10\n11\n");
    assert_eq!(read_sequences(&unowned), "5\n");

    let branch = git(root, &["branch", "--show-current"]);
    let startup_fix = fixture_fix(root, "worker-startup", "startup.txt", &branch);
    successful(report(
        root,
        delivery(group(&dispatch, "startup"), &startup_fix, 2),
    ));
    fs::write(recording.join("unresolved.seq"), "5\n").unwrap();
    successful(plan(
        root,
        bind_delivery(
            json!({"lookahead":[{
                "sequences_file":"unresolved.seq", "evidence":"No ownership evidence yet."
            }]}),
            &analyst,
        ),
    ));
    assert!(!command(root, &["run"]).status.success());

    let findings = bind_delivery(
        json!({"lookahead":[{
            "sequences_file":"ownership.seq", "scope":"api:/users/*", "group":"users",
            "evidence":"Source call path associates this dependency with the users API."
        }]}),
        &analyst,
    );
    fs::write(recording.join("ownership.seq"), "5,6\n").unwrap();
    let rejected = plan(root, findings.clone());
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("seq 6"));
    let checked = confirmation(worker, "checked.seq");
    fs::write(recording.join("checked.seq"), "8, 6\n").unwrap();
    let rejected = report(root, checked.clone());
    assert!(!rejected.status.success());
    fs::write(recording.join("checked.seq"), "8\n").unwrap();
    successful(report(root, checked));
    assert_eq!(read_sequences(&owned), "9\n10\n11\n");

    let commit = fixture_fix(root, "worker-lookahead", "users.txt", &branch);
    fs::write(recording.join("fix.seq"), "9\n10\n").unwrap();
    let partial = successful(report(
        root,
        json!({"kind":"fixes", "fixes":[{
            "group":"users", "assignment_id":id, "commit":commit,
            "sequences_file":"fix.seq", "checks":["users API test passed"]
        }]}),
    ));
    assert_ne!(
        partial["handoff"]["workflow_action"]["details"]["task"]["requirement"],
        "integration_required"
    );
    assert!(!command(root, &["run"]).status.success());
    fs::write(recording.join("checked.seq"), "11\n").unwrap();
    successful(report(root, confirmation(worker, "checked.seq")));
    let blocked = assignments(root);
    assert_eq!(blocked["action"]["kind"], "setup_required");
    assert_eq!(blocked["action"]["role"], "issue-analyst");
    assert_eq!(blocked["action"]["details"]["seq"], 5);
    assert_eq!(blocked["action"]["query"], json!(["task", task["task_id"]]));
    assert_eq!(read_sequences(&unowned), "5\n");
    assert!(!command(root, &["run"]).status.success());

    fs::write(recording.join("ownership.seq"), "5\n").unwrap();
    let shared_component = bind_delivery(
        json!({"lookahead":[{
            "sequences_file":"ownership.seq", "scope":"component:users-data", "group":"users",
            "evidence":"Source callers share the same users data adapter."
        }]}),
        &analyst,
    );
    successful(plan(root, shared_component));
    register_implementers(root);
    let assigned = assignments(root);
    let worker = group(&assigned, "users");
    assert_eq!(worker["items"][0]["scope"], "component:users-data");
    assert_eq!(worker["items"][0]["sequences"], json!([5, 7]));
    fs::write(recording.join("checked.seq"), "5, 7\n").unwrap();
    let ready = successful(report(root, confirmation(worker, "checked.seq")));
    assert_dispatch(&ready, "integration_required", "code-integrator");
}

#[tokio::test]
async fn case_dispatch_uses_only_effective_owners_for_corrected_dependencies() {
    use traffic_e2e::session::case_dispatch;
    use traffic_model::recording::identity::IdentityKind;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    fs::write(
        root.join(".traffic-e2e/apis.yaml"),
        "actual: [/actual]\noriginal: [/original]\n",
    )
    .unwrap();
    let recording = recording_dir(root);
    seal_event_fixture(
        &recording,
        &[(800, "GET", "/actual"), (900, "GET", "/original")],
        &[],
        true,
    )
    .await;
    let manifest: Value =
        serde_json::from_slice(&fs::read(recording.join("dependency-manifest.json")).unwrap())
            .unwrap();
    let epoch = serde_json::from_value(manifest["run_epoch"].clone()).unwrap();
    let corrections = json!({
        "recording_id":RECORDING_ID,"recording_epoch":epoch,
        "dependencies":{
            "5":{"case_request_seq":8,"case_id":IdentityKind::Case.bridge(epoch,8)},
            "10":{"case_request_seq":8,"case_id":IdentityKind::Case.bridge(epoch,8)}
        }
    });
    fs::write(
        root.join("replay-dependency-ownership.json"),
        serde_json::to_vec(&corrections).unwrap(),
    )
    .unwrap();
    let dispatch = |sequences| {
        case_dispatch(
            root,
            &recording,
            10,
            &sequences,
            &root.join("report.json"),
            None,
        )
        .unwrap()
    };
    let corrected = dispatch([10].into());
    assert_eq!(
        corrected
            .cases
            .iter()
            .map(|case| case.request_seq)
            .collect::<Vec<_>>(),
        [8]
    );
    assert_eq!(corrected.cases[0].findings, [10, 11].into());
    assert_eq!(corrected.cases[0].group, "actual");
    let both = dispatch([10, 12].into());
    assert_eq!(both.cases.len(), 2);
    assert_eq!(both.cases[1].findings, [12].into());
    let report = root.join("report.json");
    let earlier = case_dispatch(root, &recording, 5, &[5].into(), &report, None).unwrap();
    assert_eq!(earlier.through_sequence, 7);
    assert_eq!(earlier.cases[0].request_seq, 8);
    assert_eq!(earlier.cases[0].findings, [5, 7].into());
    assert_eq!(earlier.exchanges.get(&7), Some(&5));
    let mut foreign = corrections;
    foreign["recording_epoch"] = json!(uuid::Uuid::new_v4());
    fs::write(
        root.join("replay-dependency-ownership.json"),
        serde_json::to_vec(&foreign).unwrap(),
    )
    .unwrap();
    assert!(case_dispatch(root, &recording, 10, &[10].into(), &report, None).is_err());
}
