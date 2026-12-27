//! Inspect only the shape and ownership of generated samples in a sealed recording.
use super::{
    findings::{arguments, query},
    *,
};
use traffic_model::{
    observation::source::{SOURCE_GENERATED_INPUTS, SOURCE_OBSERVATIONS},
    recording::{LedgerFileIdentity, MANIFEST_FILE, identity::IdentityKind},
};
use traffic_recording_store::{
    session::ownership::FROZEN_FILE,
    source::{digest, recording::manifest},
};
use uuid::Uuid;

struct Fixture {
    epoch: Uuid,
    owner: Uuid,
    child: Uuid,
}

async fn recorded(root: &Path) -> Fixture {
    configure(root);
    fs::write(root.join(".traffic-e2e/apis.yaml"), "items: [/items]\n").unwrap();
    commit_catalog(root);
    let recording = recording_dir(root);
    seal_event_fixture(&recording, &[(800, "GET", "/items")], &[], true).await;
    let (_, mut manifest) = manifest(&recording).unwrap();
    let epoch = manifest.run_epoch;
    let owner = Uuid::new_v4();
    let child = Uuid::new_v4();
    let scope = json!({"kind":"case","case_id":IdentityKind::Case.bridge(epoch,8)});
    let mut frames = Vec::new();
    let mut add = |seq: u64, scope: &Value, sample: Value| {
        let context = json!({"scope":scope,"task_id":child,"operation_id":Uuid::new_v4()});
        let row = json!({"sequence":seq,"received_offset_micros":seq+100,"event":{"kind":"generated_value",
            "phase":"complete","context":context,"monotonic_ns":seq,"generated_value":sample}});
        serde_json::to_writer(&mut frames, &row).unwrap();
        frames.push(b'\n');
    };
    add(
        12,
        &scope,
        json!({"site":"checkout.id","input":{"format":"text","value":"hidden-token"},"constraint":{"kind":"regex","pattern":"hidden-.*"}}),
    );
    add(
        33,
        &scope,
        json!({"site":"checkout.reference","reference":{"kind":"request","protocol":"redis",
        "selector":{"kind":"argument","index":0,"pointer":"/hidden-field"},"sha256":digest(b"secret"),"pattern":"hidden-pattern"}}),
    );
    add(
        48,
        &json!({"kind":"process"}),
        json!({"site":"maintenance.tick","input":{"format":"unix_seconds","value":1724167312}}),
    );
    fs::write(recording.join(SOURCE_OBSERVATIONS), []).unwrap();
    manifest.files.push(LedgerFileIdentity {
        path: SOURCE_OBSERVATIONS.into(),
        length: 0,
        sha256: digest(&[]),
        chunk_root: None,
    });
    fs::write(recording.join(SOURCE_GENERATED_INPUTS), &frames).unwrap();
    manifest.files.push(LedgerFileIdentity {
        path: SOURCE_GENERATED_INPUTS.into(),
        length: frames.len() as u64,
        sha256: digest(&frames),
        chunk_root: None,
    });
    fs::write(
        recording.join(MANIFEST_FILE),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    Fixture {
        epoch,
        owner,
        child,
    }
}

fn no_values(page: &Value) {
    let output = page.to_string();
    for secret in [
        "hidden",
        "1724167312",
        "selector",
        "constraint",
        "value",
        "pattern",
        &digest(b"secret"),
    ] {
        assert!(!output.contains(secret), "{secret} exposed in {page}");
    }
}

#[tokio::test]
async fn source_inputs_need_no_attempt_validate_the_entire_seal_and_page_exact_filters() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let fixture = recorded(root).await;
    let args = [
        "inputs",
        "--recording-run-id",
        RECORDING_ID,
        "--case-request-seq",
        "8",
        "--limit",
        "1",
    ];
    let first = successful(command(root, &args));
    assert_eq!(first["matched_rows"], 2);
    assert_eq!(first["matched_draws"], 2);
    assert_eq!(first["rows"][0]["observation"], 12);
    assert_eq!(
        first["rows"][0]["observed_task_id"],
        fixture.child.to_string()
    );
    assert_eq!(first["rows"][0]["format"], "text");
    assert_eq!(first["rows"][0]["kind"], "inline");
    assert_eq!(first["rows"][0]["received_offset_micros"], 112);
    assert!(first.get("attempt_id").is_none());
    no_values(&first);
    let second = query(root, &first["next"]);
    assert_eq!(second["rows"][0]["observation"], 33);
    assert_eq!(second["rows"][0]["kind"], "request");
    assert_eq!(second["rows"].as_array().unwrap().len(), 1);
    assert!(second.get("next").is_none());
    no_values(&second);
    let mut wrong = arguments(&first["next"]);
    let case = wrong.iter().position(|arg| *arg == "8").unwrap();
    wrong[case] = "9";
    assert!(!command(root, &wrong).status.success());
    let mut exact = args[..3].to_vec();
    exact.extend(["--observation", "48"]);
    let only = successful(command(root, &exact));
    no_values(&only);
    assert_eq!(only["rows"][0]["scope"]["kind"], "process");
    let path = recording_dir(root).join(SOURCE_GENERATED_INPUTS);
    let frames = fs::read_to_string(&path)
        .unwrap()
        .replace("1724167312", "1724167313");
    fs::write(path, frames).unwrap();
    let failed = command(root, &args);
    assert!(!failed.status.success());
    assert!(failed.stdout.is_empty());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("sealed recording"));
}

#[tokio::test]
async fn frozen_input_query_keeps_task_inheritance_site_changes_and_evidence_distinct() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let Fixture {
        epoch,
        owner,
        child,
    } = recorded(root).await;
    let registered = run_attempt_with_invalid_source(
        root,
        &["run", "--user-confirm", "--recording-run-id", RECORDING_ID],
    );
    let attempt = registered["attempt_id"].as_str().unwrap();
    let run = registered["run_key"].as_str().unwrap();
    let file = Path::new(registered["report"].as_str().unwrap()).with_file_name(FROZEN_FILE);
    let scope = json!({"kind":"process"});
    let case = IdentityKind::Case.bridge(epoch, 8);
    let mut plan = json!({"recording_id":RECORDING_ID,"recording_epoch":epoch,"dependencies":{},
    "task_paths":[{"scope":scope,"task_id":owner,"path":"maintenance/tick"}],
    "inherited_tasks":[{"scope":scope,"task_id":child,"owner":owner}],
    "generated_cases":{"8":case},
    "generated_sites":[{"source_site":"checkout.id","target_site":"order.token","observation":12}],
    "generated_inputs":[
        {"case_request_seq":8,"evidence_seq":12,"site":"order.token","before_observation":12,
         "source":{"kind":"response_part","pointer":"/hidden","pattern":"hidden-pattern"}},
        {"source_task_id":owner,"evidence_seq":20,"site":"maintenance.clock","repeat":3,
         "source":{"kind":"literal","input":{"format":"unix_seconds","value":1724167312}}}
    ]});
    fs::write(&file, serde_json::to_vec(&plan).unwrap()).unwrap();
    let selection = [
        "inputs",
        "--recording-run-id",
        RECORDING_ID,
        "--run-key",
        run,
        "--attempt",
        attempt,
    ];
    let mut bound = selection.to_vec();
    let task = owner.to_string();
    bound.extend(["--source-task-id", &task]);
    let rows = successful(command(root, &bound));
    no_values(&rows);
    assert_eq!(rows["attempt_id"], attempt);
    assert_eq!(rows["rows"].as_array().unwrap().len(), 2);
    assert_eq!(rows["rows"][0]["observed_task_id"], child.to_string());
    assert_eq!(rows["rows"][0]["source_task_id"], task);
    assert_eq!(rows["matched_rows"], 2);
    assert_eq!(rows["matched_draws"], 4);
    assert_eq!(rows["rows"][1]["repeat"], 3);
    assert_eq!(rows["rows"][1]["evidence_seq"], 20);
    assert!(rows["rows"][1].get("observation").is_none());
    let mut site = selection.to_vec();
    site.extend(["--case-request-seq", "8", "--site", "order.token"]);
    let rows = successful(command(root, &site));
    no_values(&rows);
    assert_eq!(rows["rows"][0]["source_site"], "checkout.id");
    assert_eq!(rows["rows"][0]["site"], "order.token");
    assert_eq!(rows["rows"][1]["before_observation"], 12);
    assert_eq!(rows["rows"][1]["kind"], "response_part");
    assert_eq!(rows["rows"].as_array().unwrap().len(), 2);
    site.extend(["--evidence-seq", "12"]);
    let only = successful(command(root, &site));
    assert_eq!(only["rows"].as_array().unwrap().len(), 1);
    assert_eq!(only["rows"][0]["evidence_seq"], 12);
    let mut raw = selection[..3].to_vec();
    raw.extend(["--site", "order.token"]);
    assert_eq!(successful(command(root, &raw))["rows"], json!([]));
    plan["recording_epoch"] = json!(Uuid::new_v4());
    fs::write(&file, serde_json::to_vec(&plan).unwrap()).unwrap();
    assert!(!command(root, &bound).status.success());
    let outside = root.join("elsewhere.json");
    plan["recording_epoch"] = json!(epoch);
    fs::write(&outside, serde_json::to_vec(&plan).unwrap()).unwrap();
    fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink(&outside, &file).unwrap();
    assert!(!command(root, &bound).status.success());
}
