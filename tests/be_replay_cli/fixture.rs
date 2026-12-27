use super::*;
pub(super) async fn seal_events(recording: &Path) {
    seal_events_with_apis(recording, &[]).await;
}

pub(super) async fn seal_events_with_apis(recording: &Path, requests: &[(u64, &str, &str)]) {
    seal_event_fixture(recording, requests, &[], false).await;
}

pub(super) async fn seal_events_for_window(
    recording: &Path,
    requests: &[(u64, &str, &str)],
    dependency_offsets: &[u64],
) {
    seal_event_fixture(recording, requests, dependency_offsets, false).await;
}

pub(super) async fn seal_event_fixture(
    recording: &Path,
    requests: &[(u64, &str, &str)],
    dependency_offsets: &[u64],
    close_last_case: bool,
) {
    seal_with_responses(
        recording,
        requests,
        dependency_offsets,
        usize::from(close_last_case),
    )
    .await;
}

pub(super) async fn seal_all_responses(
    recording: &Path,
    requests: &[(u64, &str, &str)],
) -> Vec<u64> {
    seal_with_responses(recording, requests, &[], requests.len()).await
}

async fn seal_with_responses(
    recording: &Path,
    requests: &[(u64, &str, &str)],
    dependency_offsets: &[u64],
    close_count: usize,
) -> Vec<u64> {
    assert!(close_count <= requests.len());
    fs::create_dir_all(recording).unwrap();
    let run_epoch = uuid::Uuid::new_v4();
    let process_epoch = uuid::Uuid::new_v4();
    let mut ledger = LedgerFiles::initialize_for_mode(recording, run_epoch, process_epoch, true)
        .await
        .unwrap();
    let mut stream = JsonlWriterPool::new(JsonlBufferSettings {
        capacity: 4096,
        flush_interval: std::time::Duration::from_secs(1),
    });
    let mut sequence = 0;
    for (dependency, mut row) in [
        (false, json!({"event_type": "source_start"})),
        (false, json!({"event_type": "ready"})),
        (
            true,
            json!({"event_type": "message_started", "dependency_sequence": 3}),
        ),
        (
            true,
            json!({"event_type": "wire_output_started", "dependency_sequence": 3,
            "output": {"kind": "end"}}),
        ),
        (
            true,
            json!({"event_type": "capture_started", "dependency_sequence": 5,
            "phase": "runtime"}),
        ),
        (
            true,
            json!({"event_type": "wire_output", "dependency_sequence": 3,
            "output": {"kind": "end"}}),
        ),
        (
            true,
            json!({"event_type": "wire_output", "dependency_sequence": 5,
            "output": {"kind": "end"}}),
        ),
    ] {
        sequence += 1;
        row["sequence"] = json!(sequence);
        row["offset_micros"] = json!((sequence - 1) * 100);
        if dependency {
            let row = serde_json::from_value(row).unwrap();
            ledger.append_event(&mut stream, &row).await.unwrap();
        } else {
            let row = serde_json::from_value(row).unwrap();
            ledger
                .append_session_event(&mut stream, &row)
                .await
                .unwrap();
        }
    }
    let mut offset = (sequence - 1) * 100;
    let mut unfinished = Vec::with_capacity(close_count);
    for (index, &(at, method, path)) in requests.iter().enumerate() {
        sequence += 1;
        offset = at;
        let exchange =
            traffic_model::recording::identity::IdentityKind::Case.bridge(run_epoch, sequence);
        let row = serde_json::from_value(json!({
            "sequence":sequence, "offset_micros": offset, "event_type":"primary_request",
            "exchange":exchange, "request":{"method":method,"uri":path}
        }))
        .unwrap();
        ledger
            .append_session_event(&mut stream, &row)
            .await
            .unwrap();
        if index >= requests.len() - close_count {
            unfinished.push(exchange);
        }
    }
    for &at in dependency_offsets {
        offset = at;
        let dependency_sequence = sequence + 1;
        for mut row in [
            json!({"event_type":"capture_started", "dependency_sequence":dependency_sequence,
                "phase":"runtime"}),
            json!({"event_type":"wire_output", "dependency_sequence":dependency_sequence,
                "output":{"kind":"end"}}),
        ] {
            sequence += 1;
            row["sequence"] = json!(sequence);
            row["offset_micros"] = json!(offset);
            ledger
                .append_event(&mut stream, &serde_json::from_value(row).unwrap())
                .await
                .unwrap();
        }
    }
    let mut responses = Vec::with_capacity(close_count);
    for exchange in unfinished {
        let admission = sequence + 1;
        for mut row in [
            json!({"event_type":"capture_started", "dependency_sequence":admission,
                "phase":"runtime", "admitted_case":exchange}),
            json!({"event_type":"wire_output", "dependency_sequence":admission, "output":{"kind":"end"}}),
        ] {
            sequence += 1;
            offset += 100;
            row["sequence"] = json!(sequence);
            row["offset_micros"] = json!(offset);
            ledger
                .append_event(&mut stream, &serde_json::from_value(row).unwrap())
                .await
                .unwrap();
        }
        sequence += 1;
        offset += 100;
        responses.push(sequence);
        let row = serde_json::from_value(json!({
            "sequence":sequence, "offset_micros":offset, "event_type":"primary_response_end", "exchange":exchange
        })).unwrap();
        ledger
            .append_session_event(&mut stream, &row)
            .await
            .unwrap();
    }
    for event in ["stop", "source_exit"] {
        sequence += 1;
        offset += 100;
        let mut row = json!({"sequence":sequence, "offset_micros":offset, "event_type":event});
        if event == "source_exit" {
            row["status"] = json!(0);
        }
        ledger
            .append_session_event(&mut stream, &serde_json::from_value(row).unwrap())
            .await
            .unwrap();
    }
    finish_session(recording, run_epoch, process_epoch, ledger, stream).await;
    responses
}

pub(super) async fn finish_session(
    recording: &Path,
    run_epoch: uuid::Uuid,
    process_epoch: uuid::Uuid,
    mut ledger: LedgerFiles,
    mut stream: JsonlWriterPool,
) {
    let files = ledger.seal(&mut stream).await.unwrap();
    let manifest = json!({
        "schema": "traffic-recording/v14",
        "run_id": recording.file_name().unwrap().to_str().unwrap(),
        "run_epoch": run_epoch, "process_epochs": [process_epoch],
        "capture_policy_identity": "fixture", "sealed": true, "capture_complete": true,
        "source_artifact": {"status": "unavailable", "reason": "fixture"},
        "coverage": {"admitted": 0, "terminal": 0, "capture_failures": 0,
            "inventory_gaps": false, "pending": []},
        "records": 0, "unattributed_records": 0, "inputs": [], "files": files,
        "semantic_inventory": {"total_mandatory": 0, "by_owner_kind": {},
            "unsupported_by_scope": {}, "unattributed_dependencies": 0},
    });
    fs::write(
        recording.join("dependency-manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
}
