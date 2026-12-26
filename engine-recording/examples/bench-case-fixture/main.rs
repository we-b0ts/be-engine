//! Write the synthetic Case benchmark through the same Recorder as a real run.
//! No production read path accepts a separate benchmark recording format.

use std::{
    fs::{self, File},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use traffic_engine_evidence::policy_evidence::{self, TargetMetadata, WitnessManifest};
use traffic_engine_recording::{Recorder, RecorderEvent, recorder::CaseContext};
use traffic_recording_store::source::{RecordLocation, RecordStream, recording};
use uuid::Uuid;

mod native;

#[derive(Deserialize)]
struct Fixture {
    kind: String,
    cases: Vec<Uuid>,
    queries: usize,
    host: String,
    port: u16,
    workload: native::Workload,
}

#[derive(Serialize)]
struct SourceRow<'a> {
    locator: RecordLocation,
    event: &'a serde_json::value::RawValue,
}

async fn record_case(
    recorder: &Recorder,
    root: &Path,
    fixture: &Fixture,
    ordinal: usize,
) -> Result<()> {
    let id = fixture.cases[ordinal];
    let case = CaseContext {
        id,
        rule_name: "benchmark".into(),
        uri_group: None,
    };
    let dir = root.join(id.to_string());
    recorder
        .write_case_json(&case, "admission.json", &json!({"fixture":true}))
        .await?;
    for file in ["request.json", "expected-response.json"] {
        let value: Value = serde_json::from_slice(&fs::read(dir.join(file))?)?;
        recorder.write_case_json(&case, file, &value).await?;
    }
    for item in 0..fixture.queries {
        let event = fixture.event(ordinal, item)?;
        recorder
            .append_case_dependency(&case, &event, "benchmark")
            .await?;
    }
    recorder.publish_case(&case).await
}

#[derive(Deserialize)]
struct BenchmarkCase {
    case_id: Uuid,
    case_dir: PathBuf,
}

#[derive(Deserialize)]
struct Report {
    cases: Vec<BenchmarkCase>,
    policy_witnesses: WitnessManifest,
    target_observation_key_context: PathBuf,
}

#[derive(Serialize)]
struct TargetRow<'a> {
    metadata: &'a TargetMetadata,
    event: &'a serde_json::value::RawValue,
}

/// Exercise the engine's authentication and observation reader after timing.
fn observations(report: &Path) -> Result<()> {
    let Report {
        cases,
        policy_witnesses,
        target_observation_key_context,
    } = serde_json::from_slice(&fs::read(report)?)?;
    // This development helper only exports synthetic Case requests.
    let benchmark = target_observation_key_context.join("apis/benchmark");
    ensure!(
        !cases.is_empty()
            && cases.iter().enumerate().all(|(ordinal, case)| {
                case.case_id == Uuid::from_u128(0x10000 + ordinal as u128)
                    && case.case_dir == benchmark.join(case.case_id.to_string())
            }),
        "expected an isolated synthetic benchmark report"
    );
    let path = policy_evidence::verify(report, &policy_witnesses)?;
    let graph = policy_witnesses
        .graph()
        .context("missing Target observations")?;
    let case_ids: std::collections::HashSet<_> =
        cases.iter().map(|case| case.case_id.to_string()).collect();
    ensure!(
        graph
            .targets
            .iter()
            .all(|target| case_ids.contains(&target.metadata.case_id)),
        "observation outside synthetic benchmark"
    );
    let mut stdout = BufWriter::new(std::io::stdout().lock());
    for (index, target) in graph.targets.iter().enumerate() {
        let bytes = policy_evidence::read_target(
            &path,
            &policy_witnesses,
            index,
            &target_observation_key_context,
        )?;
        serde_json::to_writer(
            &mut stdout,
            &TargetRow {
                metadata: &target.metadata,
                event: serde_json::from_slice(&bytes)?,
            },
        )?;
        writeln!(stdout)?;
    }
    stdout.flush()?;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let action = args.next().context("expected record or observations")?;
    let root = PathBuf::from(
        args.next()
            .context("expected fixture directory or report")?,
    );
    if action == "observations" {
        return observations(&root);
    }
    ensure!(action == "record", "expected record or observations");
    let fixture: Fixture =
        serde_json::from_slice(&fs::read(root.join("synthetic-benchmark.json"))?)?;
    ensure!(
        fixture.kind == "traffic-e2e-synthetic-benchmark" && !fixture.cases.is_empty(),
        "expected a synthetic Case benchmark"
    );
    let output = root.join("recordings");
    fs::create_dir(&output)?;
    let recorder = Recorder::new(output).await?;
    ensure!(
        fixture.host.ends_with(".case-benchmark.invalid") && fixture.queries > 0,
        "invalid benchmark fixture"
    );
    recorder
        .observe_accessed_endpoint(&fixture.host, fixture.port)
        .await?;
    for ordinal in 0..fixture.cases.len() {
        record_case(&recorder, &root, &fixture, ordinal).await?;
    }
    ensure!(
        !recorder.finish_run().await?,
        "synthetic benchmark failed to seal"
    );
    let run = recorder.run_dir();
    let (_, manifest) = recording::manifest(run)?;
    ensure!(
        manifest.capture_complete && manifest.unattributed_records == 0,
        "incomplete synthetic benchmark"
    );
    // Export the verified physical locations outside the sealed Recording.
    let mut rows = RecordStream::open(&recording::dependency_path(run))?;
    let mut out = BufWriter::new(File::create_new(root.join("source-locations.jsonl"))?);
    while let Some((locator, raw)) = rows.next()? {
        serde_json::to_writer(
            &mut out,
            &SourceRow {
                locator,
                event: serde_json::from_slice(raw)?,
            },
        )?;
        writeln!(out)?;
    }
    out.flush()?;
    println!("{}", run.display());
    Ok(())
}
