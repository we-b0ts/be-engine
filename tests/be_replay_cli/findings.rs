//! A completed timeline can still have multiple failed contracts.
use super::*;

async fn attempt(root: &Path) -> Value {
    configure(root);
    fs::write(root.join(".traffic-e2e/apis.yaml"), "items: [/items]\n").unwrap();
    commit_catalog(root);
    seal_event_fixture(&recording_dir(root), &[(800, "GET", "/items")], &[], true).await;
    run_attempt_with_invalid_source(
        root,
        &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
    )
}

fn publish_findings(attempt: &mut Value) {
    let evidence = Path::new(attempt["progress"].as_str().unwrap())
        .with_file_name("deferred-response-findings.jsonl");
    fs::write(
        &evidence,
        concat!(
            "{\"sequence\":11,\"kind\":\"response_optional\",\"pointer\":\"/a\",\"source\":\"null\",\"target\":\"missing\"}\n",
            "{\"sequence\":11,\"kind\":\"response_optional\",\"pointer\":\"/b\",\"source\":\"missing\",\"target\":\"empty_string\"}\n"
        ),
    )
    .unwrap();
    attempt["events"] = json!({
        "total":13, "matched":13, "last_sequence":13, "complete":true,
        "deferred_findings":{"first_sequence":11, "count":2, "retained":2, "bytes":fs::metadata(&evidence).unwrap().len(), "evidence":evidence}
    });
    attempt["phase"] = json!("finalizing");
    attempt["error"] = json!("Replay found 2 deferred differences starting at sequence 11");
    attempt["apis"] = json!({"verified":0,"total":1});
    attempt["cases"] = json!({"completed":1,"total":1});
    persist_attempt(attempt);
}

pub(super) fn arguments(args: &Value) -> Vec<&str> {
    args.as_array()
        .unwrap()
        .iter()
        .map(|arg| arg.as_str().unwrap())
        .collect()
}

pub(super) fn query(root: &Path, args: &Value) -> Value {
    successful(command(root, &arguments(args)))
}

#[tokio::test]
async fn a_complete_failed_timeline_keeps_the_first_repair_and_its_case_query() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut registered = attempt(root).await;
    publish_findings(&mut registered);

    let status = successful(command(root, &["status"]));
    assert_eq!(status["failure"]["seq"], 11, "{status}");
    assert_eq!(status["failure"]["seq_role"], "first_finding");
    assert!(status["failure"].get("expected").is_none());
    assert_eq!(status["case_review"]["owner"]["case_request_seq"], 8);
    assert_eq!(status["case_review"]["owner"]["group"], "items");
    assert_eq!(status["case_review"]["pending_cases"], 1);
    let source = query(root, &status["failure"]["queries"]["event"]);
    assert_eq!(source["events"][0]["sequence"], 11);
    let members = command(root, &arguments(&status["failure"]["queries"]["case"]));
    assert!(members.status.success());
    assert_eq!(members.stdout, b"8\n9\n10\n11\n");

    let task = query(root, &status["action"]["query"]);
    assert_eq!(task["failure"], status["failure"]);
    let history = successful(command(
        root,
        &[
            "status",
            "--attempt-id",
            registered["attempt_id"].as_str().unwrap(),
        ],
    ));
    assert_eq!(history["failure"]["seq"], 11);
    assert_eq!(
        history["failure"]["queries"]["event"],
        status["failure"]["queries"]["event"]
    );
    assert!(history["action"].is_null());
}

#[tokio::test]
async fn foreground_failure_explains_the_same_fault_as_its_registered_status() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    let recording = recording_dir(root);
    seal_events(&recording).await;
    fs::write(recording.join("events.tsv"), b"broken\n").unwrap();
    let output = command(
        root,
        &[
            "run",
            "--wait",
            "--user-confirm",
            "--recording-run-id",
            RECORDING_ID,
        ],
    );
    assert!(!output.status.success());
    let run: Value = serde_json::from_slice(&output.stdout).unwrap();
    let status = successful(command(root, &["status"]));
    assert_eq!(
        run["session"]["attempt_id"],
        status["session"]["attempt_id"]
    );
    assert!(status["failure"]["reason"].is_string());
    assert_eq!(run["failure"], status["failure"]);
}

fn add_requests(registered: &mut Value) {
    let path = Path::new(registered["report"].as_str().unwrap())
        .with_file_name("replay-report-deferred-http-header-findings.jsonl");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let id = uuid::Uuid::from_u128(19);
    let row = json!({"sequence":9, "kind":"dependency_header","header":"x-request",
                     "target_observation_id":id});
    let line = format!("{row}\n");
    fs::write(&path, &line).unwrap();
    registered["events"]["deferred_http_header_findings"] = json!({
        "first_sequence":9,"count":2,"retained":1,"bytes":line.len(),"evidence":path,
    });
    persist_attempt(registered);
}

#[tokio::test]
async fn finding_pages_are_bounded_resumable_and_stay_with_their_registered_attempt() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut registered = attempt(root).await;
    publish_findings(&mut registered);
    add_requests(&mut registered);
    let status = successful(command(root, &["status"]));
    let summary = &status["findings"];
    assert_eq!(summary["count"], 4);
    assert_eq!(summary["retained"], 3);
    assert_eq!(summary["omitted"], 1);
    let mut args = arguments(&summary["query"]);
    args.extend(["--limit", "1"]);
    let first = successful(command(root, &args));
    assert_eq!(first["rows"].as_array().unwrap().len(), 1);
    assert_eq!(first["rows"][0]["sequence"], 9);
    assert_eq!(first["rows"][0]["kind"], "dependency_header");
    assert_eq!(first["queries"]["targets"][0][2], registered["attempt_id"]);
    assert_eq!(
        query(root, &first["queries"]["events"])["events"][0]["sequence"],
        9
    );

    // The first page consumed sequence 9. Continuing in a new selection
    // would silently skip the only matching row.
    let mut narrowed = arguments(&first["next"]);
    narrowed.extend(["--seq", "9"]);
    let rejected = command(root, &narrowed);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("findings cursor"));

    // A selection is a set. Duplicating or reordering filters keeps the page.
    let mut exact = arguments(&summary["query"]);
    exact.extend(["--seq", "9", "--seq", "11", "--limit", "1"]);
    let selected = successful(command(root, &exact));
    let mut resume = arguments(&selected["next"]);
    let first_seq = resume.iter().position(|arg| *arg == "--seq").unwrap();
    resume.swap(first_seq + 1, first_seq + 3);
    resume.extend(["--seq", "9"]);
    assert_eq!(
        successful(command(root, &resume))["rows"][0]["pointer"],
        "/a"
    );

    let branch = git(root, &["branch", "--show-current"]);
    git(root, &["switch", "dev-migration"]);
    let second = query(root, &first["next"]);
    assert_eq!(second["rows"][0]["pointer"], "/a");
    let third = query(root, &second["next"]);
    assert_eq!(third["rows"][0]["pointer"], "/b");
    assert!(third["next"].is_null());
    assert_eq!(third["attempt_id"], registered["attempt_id"]);
    let mut args = arguments(&first["next"]);
    let last = args.len() - 1;
    args[last] = "invalid";
    assert!(!command(root, &args).status.success());
    git(root, &["switch", &branch]);
    assert_eq!(
        successful(command(root, &["status"]))["action_cursor"],
        status["action_cursor"]
    );
    let task = query(root, &status["action"]["query"]);
    let assigned = query(root, &task["task"]["guide"]["findings"]);
    assert_eq!(assigned["rows"].as_array().unwrap().len(), 3);
    let mut assigned_args = arguments(&task["task"]["guide"]["findings"]);
    assigned_args.extend(["--limit", "1"]);
    let assigned_first = successful(command(root, &assigned_args));
    assert_eq!(
        query(root, &assigned_first["next"])["rows"][0]["pointer"],
        "/a"
    );
    let mut widened = arguments(&assigned_first["next"]);
    let flag = widened
        .iter()
        .position(|arg| *arg == "--assignment-id")
        .unwrap();
    widened.drain(flag..flag + 2);
    assert!(!command(root, &widened).status.success());
    assert_eq!(assigned["assignment_id"], task["task"]["assignment_id"]);
    let limited = successful(command(root, &["findings", "--seq", "11"]));
    assert_eq!(limited["rows"].as_array().unwrap().len(), 2);
    assert_eq!(
        query(root, &limited["queries"]["events"])["events"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(
        !command(root, &["findings", "--limit", "201"])
            .status
            .success()
    );
    assert!(
        !command(root, &["findings", "--limit", "0"])
            .status
            .success()
    );
}

#[tokio::test]
async fn a_failed_setup_preserves_the_previous_business_findings() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut registered = attempt(root).await;
    publish_findings(&mut registered);
    let first = successful(command(root, &["status"]));
    let task_query = first["action"]["query"].clone();
    let scoped = query(root, &task_query)["task"]["guide"]["findings"].clone();
    allow_engine_retry(root, &mut registered);
    persist_attempt(&registered);
    let advance = successful(command(root, &["status"]));
    assert_eq!(
        advance["action"]["details"]["reason"], "engine_changed",
        "{advance}"
    );
    let setup = run_attempt_with_invalid_source(root, &["run"]);
    assert_ne!(registered["attempt_id"], setup["attempt_id"]);
    let current = successful(command(root, &["findings"]));
    assert_eq!(current["attempt_id"], registered["attempt_id"]);
    assert_eq!(current["rows"].as_array().unwrap().len(), 2);
    assert_eq!(current["rows"], query(root, &scoped)["rows"]);
    assert_eq!(
        query(root, &task_query)["attempt_id"],
        registered["attempt_id"]
    );
    let later = successful(command(
        root,
        &[
            "findings",
            "--attempt",
            setup["attempt_id"].as_str().unwrap(),
        ],
    ));
    assert_eq!(later["rows"], json!([]));
}

#[tokio::test]
async fn findings_require_the_selected_attempt_and_keep_reads_inside_it() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut registered = attempt(root).await;
    publish_findings(&mut registered);
    let status = successful(command(root, &["status"]));
    let other = tempfile::tempdir().unwrap();
    let mut different = attempt(other.path()).await;
    publish_findings(&mut different);
    assert_ne!(registered["attempt_id"], different["attempt_id"]);
    let page = successful(command(other.path(), &["findings", "--limit", "1"]));
    let cursor = arguments(&page["next"])
        .windows(2)
        .find(|pair| pair[0] == "--cursor")
        .unwrap()[1];
    let mut args = arguments(&status["findings"]["query"]);
    args.extend(["--cursor", cursor]);
    let failed = command(root, &args);
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("findings cursor does not match"));

    let first = &registered["events"]["deferred_findings"]["evidence"];
    let original = Path::new(first.as_str().unwrap());
    let outside = temp.path().join("other-attempt");
    fs::rename(original, &outside).unwrap();
    std::os::unix::fs::symlink(outside, original).unwrap();
    let failed = command(root, &arguments(&status["findings"]["query"]));
    assert!(!failed.status.success());
    assert!(
        String::from_utf8_lossy(&failed.stderr).contains("outside the registered Replay attempt")
    );
}

#[tokio::test]
async fn blocked_primary_differences_and_prior_findings_stay_distinct_in_the_task() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut registered = attempt(root).await;
    let expected = json!({"sequence":11, "kind":"primary_response_end"});
    let context = json!({"count":2,"differences":[
        {"pointer":"/a","kind":"value_mismatch"},
        {"pointer":"/nested/b","kind":"missing_actual"}
    ]});
    registered["phase"] = json!("replaying");
    registered["events"] = json!({
        "total":13,"matched":10,"complete":false,"last_sequence":10,"expected":expected,
        "failure":{"expected":expected,"reported_sequence":11,"response_context":context,
                   "reason":"Target primary HTTP response differs"}
    });
    persist_attempt(&registered);
    add_deferred(&registered, &[9]);
    let status = successful(command(root, &["status"]));
    let task = query(root, &status["action"]["query"]);
    for item in [&status, &task] {
        assert_eq!(item["failure"]["response_context"], context);
        assert_eq!(item["failure"]["seq"], 11);
        assert!(item["failure"].get("seq_role").is_none());
        assert_eq!(item["findings"]["count"], 1);
    }
    let own = query(root, &task["task"]["guide"]["findings"]);
    assert_eq!(own["rows"].as_array().unwrap().len(), 1);
    assert_eq!(own["rows"][0]["sequence"], 9);
}

#[tokio::test]
async fn generated_exit_failures_keep_the_blocked_seq_and_assign_the_actual_cases() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    fs::write(
        root.join(".traffic-e2e/apis.yaml"),
        "items: [/items]\nchecks: [/checks]\n",
    )
    .unwrap();
    commit_catalog(root);
    let recording = recording_dir(root);
    seal_event_fixture(
        &recording,
        &[(800, "GET", "/items"), (900, "GET", "/checks")],
        &[],
        true,
    )
    .await;
    let (_, manifest) = traffic_recording_store::source::recording::manifest(&recording).unwrap();
    let mut registered = run_attempt_with_invalid_source(
        root,
        &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
    );
    let expected = json!({"sequence":14,"kind":"session_source_exit"});
    let pending = |case: u64, observation: u64| {
        json!({
            "scope":{"kind":"case","case_id":traffic_model::recording::identity::IdentityKind::Case.bridge(manifest.run_epoch,case)},
            "case_request_seq":case,"site":format!("claim.clock.{case}"),"consumed":0,"remaining":1,
            "next_observation":observation,"next_format":"unix_seconds"
        })
    };
    let context = json!({"kind":"unconsumed","focus":pending(8,786),"total_pending":2,"other_sites":[pending(9,799)]});
    registered["phase"] = json!("replaying");
    registered["events"] = json!({
        "total":14,"matched":13,"complete":false,"last_sequence":13,"expected":expected,
        "failure":{"expected":expected,"reported_sequence":14,"generated_context":context,"reason":"two missing clock reads"}
    });
    persist_attempt(&registered);
    let status = successful(command(root, &["status"]));
    assert_eq!(status["failure"]["seq"], 14);
    assert_eq!(status["case_review"]["owner"]["group"], "items", "{status}");
    assert_eq!(status["case_review"]["owner"]["case_request_seq"], 8);
    assert_eq!(status["case_review"]["pending_cases"], 2);
    assert_eq!(status["case_review"]["pending_sequences"], 2);
    assert_eq!(status["failure"]["generated_context"], context);
    let event = query(root, &status["failure"]["queries"]["event"]);
    assert_eq!(event["events"][0]["sequence"], 14);
    let case = command(root, &arguments(&status["failure"]["queries"]["case"]));
    assert!(case.status.success());
    assert_eq!(case.stdout, b"8\n");
    let task = query(root, &status["action"]["query"]);
    assert_eq!(task["failure"]["generated_context"], context);
    assert_eq!(task["failure"]["seq"], 14);
    let inputs = &task["failure"]["queries"]["inputs"];
    assert_eq!(inputs, &status["failure"]["queries"]["inputs"]);
    assert!(
        arguments(inputs)
            .windows(2)
            .any(|w| w == ["--case-request-seq", "8"])
    );
    assert_eq!(query(root, inputs)["rows"], json!([]));
    assert!(
        arguments(inputs)
            .windows(2)
            .any(|w| w == ["--case-request-seq", "9"])
    );
    let work = assignments(root);
    let workers = work["handoff"]["assignments"].as_array().unwrap();
    assert_eq!(workers.len(), 2);
    for worker in workers {
        let cmd = json!(["task", worker["assignment_id"]]);
        let output = query(root, &cmd);
        let guide = &output["task"]["guide"]["inputs"];
        let expected = if worker["group"] == "items" { "8" } else { "9" };
        let args = arguments(guide);
        let selected = args
            .windows(2)
            .filter(|w| w[0] == "--case-request-seq")
            .map(|w| w[1])
            .collect::<Vec<_>>();
        assert_eq!(selected, [expected]);
        assert_eq!(query(root, guide)["attempt_id"], registered["attempt_id"]);
    }
}

#[tokio::test]
async fn generated_named_task_preempts_the_unrelated_expected_api_and_ignores_recent_sites() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut registered = attempt(root).await;
    let (_, manifest) =
        traffic_recording_store::source::recording::manifest(&recording_dir(root)).unwrap();
    let report = Path::new(registered["report"].as_str().unwrap());
    let task_id = uuid::Uuid::new_v4();
    let scope = json!({"kind":"process"});
    fs::write(
        report.with_file_name("replay-dependency-ownership.json"),
        serde_json::to_vec(&json!({
            "recording_id":manifest.run_id,"recording_epoch":manifest.run_epoch,"dependencies":{},
            "task_paths":[{"scope":scope,"task_id":task_id,"path":"renewal/scan"}],
        }))
        .unwrap(),
    )
    .unwrap();
    let expected = json!({"sequence":9,"kind":"request","dependency_sequence":9});
    let context = json!({"kind":"wrong_format","focus":{"site":"renewal.clock",
        "scope":scope,"source_task_id":task_id,"remaining":2,"consumed":1,"next_format":"unix_seconds",
        "next_evidence_seq":5},"target_task_id":uuid::Uuid::new_v4(),"target_format":"integer",
        "total_pending":3,"other_sites":[{"site":"renewal.worker","scope":scope,"source_task_id":task_id,
        "consumed":1,"remaining":1,"next_observation":10}]});
    registered["phase"] = json!("replaying");
    registered["events"] = json!({"total":13,"matched":8,"complete":false,"last_sequence":8,
        "expected":expected,"failure":{"expected":expected,"generated_context":context,"reason":"clock units"}});
    persist_attempt(&registered);
    let status = successful(command(root, &["status"]));
    assert_eq!(status["failure"]["generated_context"], context, "{status}");
    assert_eq!(
        status["case_review"]["owner"]["group"], "task.renewal",
        "{status}"
    );
    assert_eq!(status["case_review"]["pending_cases"], 0);
    assert_eq!(status["case_review"]["pending_sequences"], 1);
    assert!(status["failure"]["queries"].get("case").is_none());
    let inputs = &status["failure"]["queries"]["inputs"];
    assert!(
        arguments(inputs)
            .windows(2)
            .any(|w| w == ["--source-task-id", &task_id.to_string()])
    );
    assert_eq!(query(root, inputs)["attempt_id"], registered["attempt_id"]);
    let task = query(root, &status["action"]["query"]);
    assert_eq!(task["task"]["guide"]["inputs"], *inputs);
}

#[tokio::test]
async fn generated_exit_preserves_one_process_receipt_and_independent_case_commands() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut registered = attempt(root).await;
    let (_, manifest) =
        traffic_recording_store::source::recording::manifest(&recording_dir(root)).unwrap();
    let task = uuid::Uuid::new_v4();
    let scope = json!({"kind":"process"});
    let case = traffic_model::recording::identity::IdentityKind::Case.bridge(manifest.run_epoch, 8);
    let report = Path::new(registered["report"].as_str().unwrap());
    fs::write(
        report.with_file_name(traffic_recording_store::session::ownership::FROZEN_FILE),
        serde_json::to_vec(&json!({
            "recording_id":manifest.run_id,"recording_epoch":manifest.run_epoch,"dependencies":{},
            "task_paths":[{"scope":scope,"task_id":task,"path":"renewal/scan"}],
        }))
        .unwrap(),
    )
    .unwrap();
    let expected = json!({"sequence":13,"kind":"session_source_exit"});
    let cause = json!({"kind":"unconsumed","focus":{"scope":scope,"source_task_id":task,"site":"renewal.clock",
    "consumed":0,"remaining":1,"next_observation":110},
    "total_pending":3,"other_sites":[
        {"scope":{"kind":"case","case_id":case},"case_request_seq":8,"site":"item.clock","consumed":0,"remaining":1,"next_observation":3},
        {"scope":{"kind":"case","case_id":case},"case_request_seq":8,"site":"item.id","consumed":1,"remaining":1,"next_observation":11}
    ]});
    registered["phase"] = json!("replaying");
    registered["events"] = json!({"total":13,"matched":12,"last_sequence":12,"complete":false,
        "expected":expected,"failure":{"expected":expected,"generated_context":cause,"reason":"incomplete draws"}});
    persist_attempt(&registered);
    let status = assignments(root);
    assert_eq!(
        status["case_review"]["owner"]["group"], "task.renewal",
        "{status}"
    );
    assert_eq!(status["case_review"]["pending_sequences"], 2);
    let queries = &status["failure"]["queries"];
    assert_eq!(queries["other_inputs"].as_array().unwrap().len(), 1);
    let workers = status["handoff"]["assignments"].as_array().unwrap();
    assert_eq!(workers.len(), 2);
    for worker in workers {
        let output = query(root, &json!(["task", worker["assignment_id"]]));
        let guide = &output["task"]["guide"]["inputs"];
        if worker["group"] == "items" {
            assert_eq!(guide, &queries["other_inputs"][0]);
            assert_eq!(
                arguments(guide)
                    .iter()
                    .filter(|v| **v == "--case-request-seq")
                    .count(),
                1
            );
        } else {
            assert_eq!(guide, &queries["inputs"]);
            assert!(arguments(guide).contains(&"--source-task-id"));
        }
        assert_eq!(query(root, guide)["attempt_id"], registered["attempt_id"]);
    }
}

#[tokio::test]
async fn a_late_api_keeps_its_own_evidence_after_earlier_responses_fill_the_detail_budget() {
    use traffic_session_findings::{BodyChange, Finding, Journal};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    fs::write(
        root.join(".traffic-e2e/apis.yaml"),
        "wide: [/wide]\ntail: [/tail]\n",
    )
    .unwrap();
    commit_catalog(root);
    let mut requests = (0..259)
        .map(|i| (800 + 100 * i, "GET", "/wide"))
        .collect::<Vec<_>>();
    requests.push((800 + 100 * 259, "GET", "/tail"));
    let responses = seal_all_responses(&recording_dir(root), &requests).await;
    let mut attempt = run_attempt_with_invalid_source(
        root,
        &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
    );
    let path = Path::new(attempt["progress"].as_str().unwrap())
        .with_file_name("deferred-response-findings.jsonl");
    let mut journal = Journal::new(path);
    let (&tail, earlier) = responses.split_last().unwrap();
    for &seq in earlier {
        let failures = (0..64).map(|i| Finding::ResponseBody {
            pointer: format!("/fields/{i}"),
            change: BodyChange::Value,
        });
        journal
            .record(seq, failures.chain([Finding::ResponseLimit]))
            .unwrap();
    }
    journal
        .record(
            tail,
            [Finding::ResponseBody {
                pointer: "/late".into(),
                change: BodyChange::Missing,
            }],
        )
        .unwrap();

    // The fixture ends with stop and source_exit. Only the Replay result is
    // synthetic. Case ownership and the published rows use the real formats.
    let total = tail + 2;
    attempt["events"] = json!({
        "total":total, "matched":total, "last_sequence":total, "complete":true,
        "deferred_findings":journal.into_summary().unwrap()
    });
    attempt["phase"] = json!("finalizing");
    attempt["error"] = json!("Replay found deferred response differences");
    attempt["apis"] = json!({"verified":0,"total":2});
    attempt["cases"] = json!({"completed":requests.len(),"total":requests.len()});
    persist_attempt(&attempt);

    let status = assignments(root);
    assert_eq!(status["failure"]["seq_role"], "first_finding");
    assert_eq!(status["failure"]["seq"], earlier[0]);
    assert_eq!(status["case_review"]["pending_cases"], requests.len());
    assert!(status["findings"]["omitted"].as_u64().unwrap() > 0);
    let workers = status["handoff"]["assignments"].as_array().unwrap();
    let wide = workers.iter().find(|w| w["group"] == "wide").unwrap();
    let batch = query(root, &json!(["task", wide["assignment_id"]]));
    assert_eq!(batch["task"]["api_case_count"], earlier.len());
    assert_eq!(batch["task"]["api_cases"].as_array().unwrap().len(), 32);
    let owner = workers.iter().find(|w| w["group"] == "tail").unwrap();
    let mut stale = arguments(&batch["task"]["next_cases"]);
    stale[1] = owner["assignment_id"].as_str().unwrap();
    assert!(!command(root, &stale).status.success());

    let mut page = batch;
    let mut seen = std::collections::BTreeSet::new();
    let mut pages = 0;
    loop {
        pages += 1;
        let cases = page["task"]["api_cases"].as_array().unwrap();
        assert!((1..=32).contains(&cases.len()));
        for case in cases {
            let request = case["request_seq"].as_u64().unwrap();
            assert!(seen.insert(request));
            assert_eq!(case["findings"], json!([earlier[(request - 8) as usize]]));
        }
        let Some(next) = page["task"].get("next_cases") else {
            break;
        };
        page = query(root, next);
        assert!(page.get("failure").is_none());
        assert!(page["task"].get("guide").is_none());
        assert_eq!(page["task"]["assignment_id"], wide["assignment_id"]);
    }
    assert_eq!(pages, 9);
    assert_eq!(seen.len(), earlier.len());
    let task = query(root, &json!(["task", owner["assignment_id"]]));
    let page = query(root, &task["task"]["guide"]["findings"]);
    assert_eq!(page["attempt_findings"]["limited_responses"], earlier.len());
    assert_eq!(page["rows"].as_array().unwrap().len(), 1);
    assert_eq!(page["rows"][0]["sequence"], tail);
    assert_eq!(page["rows"][0]["pointer"], "/late");
    assert!(page["next"].is_null());
    let source = query(root, &page["queries"]["events"]);
    assert_eq!(source["events"][0]["sequence"], tail);
}
