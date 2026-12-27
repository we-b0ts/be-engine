use super::*;
use traffic_model::{
    observation::{
        RequestObservation, RequestScope,
        scheduler::{Action, Outcome, SchedulerEvent},
        timer::{SourceTimerEvent, TimerTransition},
    },
    recording::identity::IdentityKind,
    session::SessionEvent,
    trace::RecordedEvent,
};
use uuid::Uuid;

async fn seal_case(root: &Path) {
    use SessionEvent::*;
    let recording = recording_dir(root);
    fs::create_dir_all(&recording).unwrap();
    let epoch = Uuid::new_v4();
    let process = Uuid::new_v4();
    let mut ledger = LedgerFiles::initialize_for_mode(&recording, epoch, process, true)
        .await
        .unwrap();
    let mut stream = JsonlWriterPool::new(JsonlBufferSettings {
        capacity: 4096,
        flush_interval: std::time::Duration::from_secs(1),
    });
    let exchange = IdentityKind::Case.bridge(epoch, 10);
    let context = RequestObservation {
        scope: RequestScope::Case { case_id: exchange },
        task_id: Uuid::new_v4(),
        operation_id: Uuid::new_v4(),
    };
    let timer = |transition| SourceTimer {
        timer: SourceTimerEvent {
            context,
            site: "batch".into(),
            stream: "orders".into(),
            occurrence: 1,
            transition,
        },
    };
    let job = |action| Scheduler {
        job: Box::new(SchedulerEvent {
            context: RequestObservation {
                operation_id: Uuid::new_v4(),
                ..context
            },
            name: "mail".into(),
            action,
        }),
    };
    for (sequence, event) in [
        (1, SourceStart),
        (2, Ready),
        (
            10,
            PrimaryRequest {
                exchange,
                request: json!({"method":"POST","uri":"/orders?ticket=private","body":"private request"}),
            },
        ),
        (11, timer(TimerTransition::Register)),
        (
            12,
            PrimaryResponseHeaders {
                exchange,
                response: json!({"status":201,"headers":{"cookie":"private header"}}),
            },
        ),
        (
            13,
            PrimaryResponsePart {
                exchange,
                part: 1,
                data_base64: "YWJjZA==".into(),
            },
        ),
        (14, PrimaryResponseEnd { exchange }),
        (15, timer(TimerTransition::Wake)),
        (
            16,
            job(Action::Submit {
                id: "a".into(),
                attempt: 1,
                periodic: false,
                delay_ms: 500,
                payload: json!({"email":"private address"}),
            }),
        ),
        (
            17,
            job(Action::Finish {
                id: "a".into(),
                attempt: 1,
                status: Outcome::Success,
                result: json!({"message":"private result"}),
            }),
        ),
        (19, Stop),
        (
            21,
            SourceExit {
                status: Some(0),
                forced_by_recorder: false,
            },
        ),
    ] {
        ledger
            .append_session_event(
                &mut stream,
                &RecordedEvent {
                    sequence,
                    offset_micros: sequence * 250_000,
                    event,
                },
            )
            .await
            .unwrap();
    }
    finish_session(&recording, epoch, process, ledger, stream).await;
}

fn events(root: &Path, flags: &[&str]) -> Value {
    let mut args = vec!["events", "--recording-run-id", RECORDING_ID];
    args.extend_from_slice(flags);
    successful(command(root, &args))
}

fn sequences(page: &Value) -> Vec<u64> {
    page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["sequence"].as_u64().unwrap())
        .collect()
}

#[tokio::test]
async fn assigned_timers_are_queryable_through_the_response_and_after_it() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    configure(root);
    seal_case(root).await;
    let assigned = command(
        root,
        &[
            "sequences",
            "--recording-run-id",
            RECORDING_ID,
            "--case-request-seq",
            "10",
        ],
    );
    assert!(
        assigned.status.success(),
        "{}",
        String::from_utf8_lossy(&assigned.stderr)
    );
    let assigned = String::from_utf8(assigned.stdout).unwrap();
    assert_eq!(assigned, "10\n11\n12\n13\n14\n15\n16\n17\n");
    let flags: Vec<_> = assigned.lines().flat_map(|seq| ["--seq", seq]).collect();
    let page = events(root, &flags);
    assert_eq!(sequences(&page), [10, 11, 12, 13, 14, 15, 16, 17]);
    let rows = &page["events"];
    assert_eq!(rows[1]["event_type"], "source_timer");
    assert_eq!(rows[1]["timer"]["transition"], "register");
    assert_eq!(rows[5]["timer"]["transition"], "wake");
    assert_eq!(rows[1]["timer"]["context"], rows[5]["timer"]["context"]);
    assert_eq!(
        rows[1]["timer"]["context"]["scope"]["case_id"],
        rows[0]["exchange"]
    );
    let timed = events(
        root,
        &["--from-seq", "11", "--window-seconds", "1", "--limit", "2"],
    );
    assert_eq!(sequences(&timed), [11, 12]);
    assert_eq!(timed["next_after_sequence"], 12);
    let next = events(
        root,
        &[
            "--from-seq",
            "11",
            "--window-seconds",
            "1",
            "--after-seq",
            "12",
        ],
    );
    assert_eq!(sequences(&next), [13, 14, 15]);
    assert!(next["next_after_sequence"].is_null());
}

#[tokio::test]
async fn summaries_protect_job_arguments_results_and_http_bodies() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    seal_case(root).await;
    let page = events(root, &[]);
    assert!(!page.to_string().contains("private"));
    let lookup = |seq| events(root, &["--seq", seq])["events"][0].clone();
    assert_eq!(lookup("10")["path"], "/orders");
    assert_eq!(lookup("12")["status"], 201);
    assert_eq!(lookup("13")["encoded_bytes"], 8);
    let submit = lookup("16");
    assert_eq!(submit["job"]["name"], "mail");
    assert_eq!(submit["job"]["action"]["delay_ms"], 500);
    assert!(submit["job"]["action"].get("payload").is_none());
    let finish = lookup("17");
    assert_eq!(finish["job"]["action"]["status"], "success");
    assert!(finish["job"]["action"].get("result").is_none());
    let page = events(
        root,
        &[
            "--seq",
            "10",
            "--seq",
            "13",
            "--seq",
            "16",
            "--seq",
            "17",
            "--payload",
        ],
    );
    let rows = &page["events"];
    assert_eq!(rows[0]["request"]["body"], "private request");
    assert_eq!(rows[1]["data_base64"], "YWJjZA==");
    assert_eq!(
        rows[2]["job"]["action"]["payload"]["email"],
        "private address"
    );
    assert_eq!(
        rows[3]["job"]["action"]["result"]["message"],
        "private result"
    );
}

#[tokio::test]
async fn application_filters_keep_the_source_window_and_page_only_matching_rows() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    seal_case(root).await;
    let page = events(root, &["--event-type", "scheduler", "--limit", "1"]);
    assert_eq!(sequences(&page), [16]);
    assert_eq!(page["next_after_sequence"], 16);
    let page = events(root, &["--event-type", "scheduler", "--after-seq", "16"]);
    assert_eq!(sequences(&page), [17]);
    assert!(page["next_after_sequence"].is_null());
    let page = events(root, &["--event-type", "source_timer"]);
    assert_eq!(sequences(&page), [11, 15]);
    let page = events(
        root,
        &[
            "--event-type",
            "source_timer",
            "--from-seq",
            "10",
            "--window-seconds",
            "1",
        ],
    );
    assert_eq!(sequences(&page), [11]);
    let page = events(
        root,
        &["--event-type", "scheduler", "--seq", "15", "--seq", "17"],
    );
    assert_eq!(sequences(&page), [17]);
    assert!(!traffic_e2e::internal_runtime::root(root).exists());
}

#[tokio::test]
async fn sequence_files_reuse_assignment_syntax_and_cannot_fall_back_to_an_unfiltered_page() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    seal_events(&recording_dir(root)).await;
    let file = root.join("assigned sequences.txt");
    let path = file.to_str().unwrap();
    fs::write(&file, "7, 3, 3\n5\n4\n").unwrap();
    let page = events(root, &["--sequences-file", path, "--limit", "2"]);
    assert_eq!(sequences(&page), [3, 4]);
    assert_eq!(page["next_after_sequence"], 4);
    let next = events(root, &["--sequences-file", path, "--after-seq", "4"]);
    assert_eq!(sequences(&next), [5, 7]);
    assert!(next["next_after_sequence"].is_null());
    let invalid = |flags: &[&str]| {
        let mut args = vec!["events", "--recording-run-id", RECORDING_ID];
        args.extend_from_slice(flags);
        let output = command(root, &args);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    };
    invalid(&["--sequences-file", path, "--seq", "3"]);
    invalid(&["--seq", "0"]);
    invalid(&["--event-type", "unknown"]);
    for content in ["", " ,  ", "0", "3\ninvalid\n"] {
        fs::write(&file, content).unwrap();
        invalid(&["--sequences-file", path]);
    }
}

#[tokio::test]
async fn sparse_queries_preserve_cross_page_deliveries_window_origins_and_diagnostic_tails() {
    use traffic_model::{
        DependencyTermination, TerminationKind, TerminationScope, TerminationSide,
        recording::CapturePhase,
        trace::{CaptureEvent, OutputKind},
    };
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let recording = recording_dir(root);
    fs::create_dir_all(&recording).unwrap();
    let epoch = Uuid::new_v4();
    let process = Uuid::new_v4();
    let mut ledger = LedgerFiles::initialize_for_mode(&recording, epoch, process, true)
        .await
        .unwrap();
    let mut stream = JsonlWriterPool::new(JsonlBufferSettings {
        capacity: 4096,
        flush_interval: std::time::Duration::from_secs(1),
    });
    ledger
        .append_session_event(
            &mut stream,
            &RecordedEvent {
                sequence: 1,
                offset_micros: 0,
                event: SessionEvent::SourceStart,
            },
        )
        .await
        .unwrap();
    let start = |dependency_sequence| CaptureEvent::Started {
        dependency_sequence,
        phase: CapturePhase::Runtime,
        observed_case: None,
        admitted_case: None,
    };
    let end = |dependency_sequence| CaptureEvent::Output {
        dependency_sequence,
        output: OutputKind::End,
    };
    let middle = (100..2048)
        .step_by(2)
        .flat_map(|seq| [(seq, start(seq)), (seq + 1, end(seq))]);
    for (sequence, event) in [
        (
            10,
            CaptureEvent::MessageStarted {
                dependency_sequence: 10,
            },
        ),
        (20, start(20)),
        (
            21,
            CaptureEvent::MessageStarted {
                dependency_sequence: 21,
            },
        ),
        (
            22,
            CaptureEvent::Output {
                dependency_sequence: 21,
                output: OutputKind::Terminated {
                    termination: DependencyTermination {
                        side: TerminationSide::Client,
                        kind: TerminationKind::Reset,
                        scope: TerminationScope::Connection,
                    },
                },
            },
        ),
        (
            23,
            CaptureEvent::Terminal {
                dependency_sequence: 21,
                outcome: "terminated".into(),
                capture_complete: true,
            },
        ),
    ]
    .into_iter()
    .chain(middle)
    .chain([
        (2049, end(10)),
        (2050, end(20)),
        (2052, CaptureEvent::Sealed),
    ]) {
        ledger
            .append_event(
                &mut stream,
                &RecordedEvent {
                    sequence,
                    offset_micros: sequence * 1000,
                    event,
                },
            )
            .await
            .unwrap();
    }
    finish_session(&recording, epoch, process, ledger, stream).await;

    let failures = events(root, &["--after-seq", "20", "--limit", "1"]);
    assert_eq!(sequences(&failures), [100]);
    let page = events(root, &["--from-seq", "2048", "--limit", "1"]);
    assert_eq!(sequences(&page), [2050]);
    assert_eq!(page["next_after_sequence"], 2050);
    let page = events(root, &["--after-seq", "2047", "--with-push-event"]);
    assert_eq!(sequences(&page), [2049, 2050, 2052]);
    let window = [
        "--after-seq",
        "2047",
        "--from-seq",
        "1050",
        "--window-seconds",
        "1",
    ];
    assert_eq!(sequences(&events(root, &window)), [2050]);
    let exact = [
        "--seq", "2049", "--seq", "101", "--seq", "2051", "--seq", "2052",
    ];
    assert_eq!(sequences(&events(root, &exact)), [101, 2049, 2052]);
    assert!(sequences(&events(root, &["--after-seq", &u64::MAX.to_string()])).is_empty());

    // Partial diagnostics inspect the excluded tail through authenticated chunks.
    let manifest = recording.join("dependency-manifest.json");
    let mut seal: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    seal["coverage"]["replay_stop_before"] = json!(104);
    seal["capture_complete"] = json!(false);
    fs::write(manifest, serde_json::to_vec(&seal).unwrap()).unwrap();
    let replay = traffic_recording_store::session_timeline::read_for_replay(&recording).unwrap();
    let error = replay.filter_map(Result::err).next().unwrap();
    assert!(error.to_string().contains("excluded Source sequence 104"));
    assert_eq!(sequences(&events(root, &exact)), [101, 2049, 2052]);
    assert_eq!(sequences(&events(root, &window)), [2050]);
    let timeline = recording.join("events.tsv");
    let mut damaged = fs::read(&timeline).unwrap();
    damaged[0] = b'9';
    fs::write(timeline, damaged).unwrap();
    let output = command(
        root,
        &[
            "events",
            "--recording-run-id",
            RECORDING_ID,
            "--seq",
            "2052",
        ],
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("chunk 0 has changed"));
}
