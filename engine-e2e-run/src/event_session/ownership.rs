//! Resolve recording-local ownership corrections before starting Replay.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs::File,
    io::Read,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use traffic_model::{
    observation::{RequestScope, task::NamedTask},
    session::SessionEvent,
};
use traffic_recording_store::session::ownership::missing_http;
use traffic_recording_store::session::{
    self, ReplayEvents,
    ownership::{CaseOwner, FROZEN_FILE, GeneratedEvidence, InheritedTask, OwnershipOverrides},
};
use uuid::Uuid;

mod binary;
use traffic_recording_store::session::ownership::GeneratedSite;

pub(crate) const PATH: &str = ".traffic-e2e/regression.yaml";
const LIMIT: u64 = 8 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Regression {
    version: u32,
    recordings: BTreeMap<String, Recording>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recording {
    #[serde(default)]
    mysql_binary_literals: Vec<binary::Evidence>,
    #[serde(default)]
    generated_sites: Vec<GeneratedSite>,
    #[serde(default)]
    missing_http_exchanges: Vec<missing_http::Exchange>,
    #[serde(default)]
    generated_inputs: Vec<GeneratedEvidence>,
    #[serde(default)]
    missing_cache_operations: Vec<crate::replay_cache::plan::MissingOperation>,
    #[serde(default)]
    dependency_ownership: Vec<Ownership>,
    #[serde(default)]
    task_paths: Vec<TaskPathCorrection>,
    #[serde(default)]
    task_parents: Vec<MissingParent>,
    #[serde(default)]
    task_ownership: Vec<WholeTaskCorrection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MissingParent {
    source_task_id: Uuid,
    parent_path: String,
    evidence_seq: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WholeTaskCorrection {
    source_task_id: Uuid,
    case_request_seq: u64,
}

#[derive(Default)]
pub(super) struct Plan {
    generated_sites: Vec<GeneratedSite>,
    mysql_binary_literals: Vec<binary::Evidence>,
    missing_http_exchanges: Vec<missing_http::Exchange>,
    generated_inputs: Vec<GeneratedEvidence>,
    missing_cache_operations: Vec<crate::replay_cache::plan::MissingOperation>,
    dependencies: BTreeMap<u64, u64>,
    task_paths: Vec<TaskPathCorrection>,
    task_parents: Vec<MissingParent>,
    task_ownership: BTreeMap<Uuid, u64>,
}

impl Plan {
    pub(super) fn corrected_task_ids(&self) -> BTreeSet<Uuid> {
        self.task_ownership.keys().copied().collect()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskPathCorrection {
    path: String,
    source_task_id: Uuid,
    case_request_seq: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ownership {
    case_request_seq: u64,
    dependency_seqs: Vec<u64>,
}

pub(crate) fn read(target: &Path) -> Result<Option<Vec<u8>>> {
    let path = target.join(PATH);
    let file = match File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= LIMIT,
        "{PATH} exceeds the {LIMIT}-byte regression plan limit"
    );
    Ok(Some(bytes))
}

/// A derived HTTP exchange fills a gap immediately before the stalled request.
/// Full preparation still validates ownership and both boundary events.
pub fn added_http_exchange(
    target: &Path,
    report: &Path,
    recording: &str,
    seq: u64,
) -> Result<bool> {
    let Some(gap) = prepare(target, recording)?
        .missing_http_exchanges
        .into_iter()
        .find(|row| row.before_request_seq == seq)
    else {
        return Ok(false);
    };
    gap.check()?;
    match File::open(report.with_file_name(FROZEN_FILE)) {
        Ok(file) => {
            let frozen: OwnershipOverrides =
                serde_json::from_reader(std::io::BufReader::new(file))?;
            ensure!(frozen.recording_id == recording, "recording changed");
            Ok(!frozen
                .missing_http_exchanges
                .iter()
                .any(|row| row.before_request_seq == seq))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e.into()),
    }
}

/// Admit a retry only for a newly supplied literal at this failed request.
/// Replay preparation validates the original digest and lossy bytes.
pub fn added_mysql_literal(
    target: &Path,
    report: &Path,
    recording: &str,
    seq: u64,
) -> Result<bool> {
    let plan = prepare(target, recording)?;
    if !plan
        .mysql_binary_literals
        .iter()
        .any(|row| row.request_seq == seq)
    {
        return Ok(false);
    }
    match File::open(report.with_file_name(FROZEN_FILE)) {
        Ok(file) => {
            let frozen: OwnershipOverrides =
                serde_json::from_reader(std::io::BufReader::new(file))?;
            ensure!(frozen.recording_id == recording, "recording changed");
            Ok(!frozen.restored_mysql.contains_key(&seq))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e.into()),
    }
}

/// A lost child-task observation can leave a dependency without its parent.
/// Only a new binding evidenced at the failed request permits another attempt.
pub fn added_task_parent(target: &Path, report: &Path, recording: &str, seq: u64) -> Result<bool> {
    let Some(row) = prepare(target, recording)?
        .task_parents
        .into_iter()
        .find(|r| r.evidence_seq == seq)
    else {
        return Ok(false);
    };
    match File::open(report.with_file_name(FROZEN_FILE)) {
        Ok(file) => {
            let frozen: OwnershipOverrides =
                serde_json::from_reader(std::io::BufReader::new(file))?;
            ensure!(frozen.recording_id == recording, "recording changed");
            Ok(!frozen
                .inherited_tasks
                .iter()
                .any(|r| r.task_id == row.source_task_id))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn added_sample(
    target: &Path,
    report: &Path,
    recording: &str,
    site: &str,
) -> Result<bool> {
    added_matching_sample(target, report, recording, |r| r.site == site)
}

// Missing intermediate draws can shift all subsequent values at the same
// site. In that case the failure is a dependency mismatch, not a missing draw.
pub(crate) fn added_sample_at(
    target: &Path,
    report: &Path,
    recording: &str,
    seq: u64,
    case_request: Option<u64>,
) -> Result<bool> {
    added_matching_sample(target, report, recording, |r| {
        // Inserting an earlier draw shifts subsequent uses of the same stream.
        // Only retry the owning Case. Replay still validates every draw and request.
        r.evidence_seq == seq
            || (r.before_observation.is_some()
                && case_request.is_some_and(|c| {
                    r.case_request_seq == Some(c) && c < r.evidence_seq && r.evidence_seq < seq
                }))
    })
}

fn added_matching_sample(
    target: &Path,
    report: &Path,
    recording: &str,
    matches: impl Fn(&GeneratedEvidence) -> bool,
) -> Result<bool> {
    let current = prepare(target, recording)?;
    // Compare evidence independently of its owner. A corrected task binding
    // can supply a missing draw without changing the number or values of draws.
    let samples = |rows: Vec<GeneratedEvidence>| -> Result<Vec<_>> {
        let mut samples = rows
            .into_iter()
            .filter(&matches)
            .map(|mut r| {
                let owner = (r.case_request_seq.take(), r.source_task_id.take());
                let count = r.repeat.take().map_or(1, |n| n.get());
                Ok((serde_json::to_vec(&r)?, count, owner))
            })
            .collect::<Result<Vec<_>>>()?;
        samples.sort_unstable();
        Ok(samples)
    };
    let next = samples(current.generated_inputs)?;
    if next.is_empty() {
        return Ok(false);
    }
    let saved = match File::open(report.with_file_name(FROZEN_FILE)) {
        Ok(file) => {
            let frozen: OwnershipOverrides =
                serde_json::from_reader(std::io::BufReader::new(file))?;
            ensure!(frozen.recording_id == recording, "recording changed");
            samples(frozen.generated_inputs)?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    if next == saved {
        return Ok(false);
    }
    // Require every previous sample, including duplicate occurrences.
    let mut remaining = next.iter();
    Ok(saved
        .iter()
        .all(|(key, count, _)| remaining.any(|(candidate, n, _)| candidate == key && n >= count)))
}

pub(super) fn prepare(target: &Path, recording_id: &str) -> Result<Plan> {
    match read(target)? {
        Some(bytes) => plan(&bytes, recording_id),
        None => Ok(Plan::default()),
    }
}

/// Expand the worker's selection using the same recording-local plan as Replay.
pub fn assigned_case_sequences(
    target: &Path,
    recording: &Path,
    requests: &BTreeSet<u64>,
) -> Result<BTreeMap<u64, BTreeSet<u64>>> {
    let (root, manifest) = traffic_recording_store::source::recording::manifest(recording)?;
    let plan = prepare(target, &manifest.run_id)?;
    session::assigned_case_sequences(&root, requests, &plan.dependencies, &plan.task_ownership)
}

pub(super) fn freeze(
    plan: Plan,
    recording: &Path,
    tape: &ReplayEvents,
    reports: &Path,
    observations: &mut crate::source_observations::Plans,
) -> Result<()> {
    let Plan {
        generated_sites,
        mysql_binary_literals,
        missing_http_exchanges,
        generated_inputs,
        missing_cache_operations,
        dependencies,
        task_paths,
        task_parents,
        task_ownership,
    } = plan;
    let mut named_tasks = std::mem::take(&mut observations.tasks);
    if generated_sites.is_empty()
        && mysql_binary_literals.is_empty()
        && missing_http_exchanges.is_empty()
        && generated_inputs.is_empty()
        && missing_cache_operations.is_empty()
        && dependencies.is_empty()
        && task_paths.is_empty()
        && task_parents.is_empty()
        && task_ownership.is_empty()
        && named_tasks.is_empty()
    {
        return Ok(());
    }
    let ids = case_ids(
        recording,
        dependencies
            .values()
            .copied()
            .chain(task_paths.iter().filter_map(|task| task.case_request_seq))
            .chain(task_ownership.values().copied())
            .chain(missing_http_exchanges.iter().map(|r| r.case_request_seq))
            .chain(missing_cache_operations.iter().map(|r| r.case_request_seq))
            .chain(generated_inputs.iter().filter_map(|r| r.case_request_seq))
            .collect(),
    )?;
    let task_ownership = task_ownership
        .into_iter()
        .map(|(task_id, case_request_seq)| {
            ensure!(
                observations.declared_process_tasks.contains(&task_id),
                "task ownership correction requires a declared Source process task {task_id}"
            );
            let case_id = ids[&case_request_seq];
            ensure!(
                observations
                    .cases_by_task
                    .get(&task_id)
                    .is_none_or(|cases| cases.len() == 1 && cases.contains(&case_id)),
                "Source task {task_id} already belongs to another Case"
            );
            Ok((
                task_id,
                CaseOwner {
                    case_request_seq,
                    case_id,
                },
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    named_tasks.extend(task_paths.into_iter().map(|task| {
        NamedTask {
            scope: task
                .case_request_seq
                .map_or(RequestScope::Process, |seq| RequestScope::Case {
                    case_id: ids[&seq],
                }),
            task_id: task.source_task_id,
            path: task.path,
        }
    }));
    for task in &mut named_tasks {
        if task.scope == RequestScope::Process
            && let Some(owner) = task_ownership.get(&task.task_id)
        {
            task.scope = RequestScope::Case {
                case_id: owner.case_id,
            };
        }
    }
    validate_paths(&named_tasks)?;
    if !task_parents.is_empty() {
        let owners = traffic_recording_store::session_records::query_dependency_owners(
            recording,
            &task_parents.iter().map(|r| r.evidence_seq).collect(),
        )?;
        for correction in task_parents {
            let child = correction.source_task_id;
            let meta = &owners[&correction.evidence_seq];
            ensure!(
                meta.scope == RequestScope::Process
                    && meta.task_id == child
                    && !child.is_nil()
                    && !dependencies.contains_key(&correction.evidence_seq)
                    && !task_ownership.contains_key(&child)
                    && !observations.cases_by_task.contains_key(&child),
                "expected unassigned process dependency {} of {child}",
                correction.evidence_seq
            );
            restore_parent(
                &mut observations.parents,
                &named_tasks,
                child,
                &correction.parent_path,
            )?;
        }
    }
    if !generated_inputs.is_empty() || !missing_cache_operations.is_empty() {
        let requests = generated_inputs
            .iter()
            .filter_map(|r| r.case_request_seq)
            .chain(missing_cache_operations.iter().map(|r| r.case_request_seq))
            .collect();
        let assigned = session::assigned_case_sequences(
            recording,
            &requests,
            &dependencies,
            &task_ownership
                .iter()
                .map(|(task, c)| (*task, c.case_request_seq))
                .collect(),
        )?;
        crate::replay_cache::plan::supplement(
            &mut observations.cache,
            missing_cache_operations,
            &ids,
            &assigned,
        )?;
        let owners = traffic_recording_store::session_records::query_dependency_owners(
            recording,
            &generated_inputs
                .iter()
                .filter(|r| r.source_task_id.is_some())
                .map(|r| r.evidence_seq)
                .collect(),
        )?;
        let mut sites = HashSet::new();
        for r in &generated_inputs {
            traffic_model::observation::generated::validate_site(&r.site)?;
            ensure!(
                sites.insert((
                    r.case_request_seq,
                    r.source_task_id,
                    &r.site,
                    r.evidence_seq
                )),
                "duplicate generated input correction for {}",
                r.site
            );
            match (r.case_request_seq, r.source_task_id) {
                (Some(case), None) => ensure!(
                    assigned
                        .get(&case)
                        .is_some_and(|s| s.contains(&r.evidence_seq)),
                    "generated input {} evidence {} outside Case {}",
                    r.site,
                    r.evidence_seq,
                    case
                ),
                (case, Some(task)) => {
                    let scope = match case {
                        Some(seq) => {
                            ensure!(
                                assigned
                                    .get(&seq)
                                    .is_some_and(|s| s.contains(&r.evidence_seq)),
                                "task evidence outside assigned Case"
                            );
                            RequestScope::Case { case_id: ids[&seq] }
                        }
                        None => RequestScope::Process,
                    };
                    let meta = &owners[&r.evidence_seq];
                    ensure!(
                        meta.scope == scope
                            && meta.task_id == task
                            && !task_ownership.contains_key(&task)
                            && !dependencies.contains_key(&r.evidence_seq)
                            && named_tasks
                                .iter()
                                .any(|t| t.scope == scope && t.task_id == task),
                        "generated input {} evidence {} outside named task {}",
                        r.site,
                        r.evidence_seq,
                        task
                    );
                }
                _ => anyhow::bail!("generated input requires case_request_seq or source_task_id"),
            }
        }
    }
    missing_http::validate(recording, &missing_http_exchanges, &ids)?;
    let overrides = OwnershipOverrides {
        generated_sites,
        restored_mysql: binary::restore(recording, mysql_binary_literals)?,
        generated_cases: generated_inputs
            .iter()
            .filter_map(|r| r.case_request_seq.map(|seq| (seq, ids[&seq])))
            .chain(
                missing_http_exchanges
                    .iter()
                    .map(|r| (r.case_request_seq, ids[&r.case_request_seq])),
            )
            .collect(),
        generated_inputs,
        missing_http_exchanges,
        recording_id: tape.run_id().to_owned(),
        recording_epoch: tape.recording_epoch(),
        dependencies: dependencies
            .into_iter()
            .map(|(sequence, case_request_seq)| {
                (
                    sequence,
                    CaseOwner {
                        case_request_seq,
                        case_id: ids[&case_request_seq],
                    },
                )
            })
            .collect(),
        inherited_tasks: inherit_tasks(&named_tasks, &observations.parents, &task_ownership)?,
        task_paths: named_tasks,
        task_ownership,
    };
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(reports.join(FROZEN_FILE))?;
    serde_json::to_writer(file, &overrides)?;
    Ok(())
}

fn case_ids(recording: &Path, mut cases: BTreeSet<u64>) -> Result<BTreeMap<u64, uuid::Uuid>> {
    let mut ids = BTreeMap::new();
    if let Some(&first) = cases.first() {
        for event in session::query_events_from(recording, first)? {
            let event = event?;
            if event.sequence > *cases.first().expect("pending Case") {
                break;
            }
            if let SessionEvent::PrimaryRequest { exchange, .. } = event.event
                && cases.remove(&event.sequence)
            {
                ids.insert(event.sequence, exchange);
                if cases.is_empty() {
                    break;
                }
            }
        }
    }
    ensure!(
        cases.is_empty(),
        "ownership correction references missing primary requests {cases:?}"
    );
    Ok(ids)
}

fn restore_parent(
    parents: &mut HashMap<(RequestScope, Uuid), Uuid>,
    named: &[NamedTask],
    child: Uuid,
    path: &str,
) -> Result<()> {
    let scope = RequestScope::Process;
    let parent = named
        .iter()
        .find(|t| t.scope == scope && t.path == path)
        .ok_or_else(|| anyhow::anyhow!("unknown Source process task {path}"))?;
    ensure!(
        !parents.contains_key(&(scope, child)) && !named.iter().any(|t| t.task_id == child),
        "cannot replace existing task ownership for {child}"
    );
    parents.insert((scope, child), parent.task_id);
    Ok(())
}

// Resolve edges once, independent of observation order. A child with its own
// path (including a reviewed correction) starts a separate binding.
fn inherit_tasks(
    named: &[NamedTask],
    parents: &HashMap<(RequestScope, Uuid), Uuid>,
    corrected: &BTreeMap<Uuid, CaseOwner>,
) -> Result<Vec<InheritedTask>> {
    let mut resolved: HashMap<_, _> = named
        .iter()
        .map(|t| ((t.scope, t.task_id), Some(t.task_id)))
        .collect();
    let mut result = Vec::new();
    let mut chain = HashSet::new();
    for &(scope, child) in parents.keys() {
        let mut current = child;
        let owner = loop {
            if let Some(owner) = resolved.get(&(scope, current)) {
                break *owner;
            }
            if corrected.contains_key(&current) {
                break None;
            }
            let Some(parent) = parents.get(&(scope, current)) else {
                break None;
            };
            ensure!(chain.insert(current), "cycle in Source task ancestry");
            current = *parent;
        };
        for task_id in chain.drain() {
            resolved.insert((scope, task_id), owner);
            if let Some(owner) = owner {
                result.push(InheritedTask {
                    scope,
                    task_id,
                    owner,
                });
            }
        }
    }
    result.sort_by_key(|t| (t.task_id, t.owner));
    Ok(result)
}

fn validate_paths(tasks: &[NamedTask]) -> Result<()> {
    let mut paths = HashSet::new();
    let mut ids = HashSet::new();
    for task in tasks {
        task.validate()?;
        ensure!(
            paths.insert((task.scope, task.path.as_str())),
            "duplicate Source task path {} in {:?}",
            task.path,
            task.scope
        );
        ensure!(
            ids.insert((task.scope, task.task_id)),
            "duplicate Source task ID {} in {:?}",
            task.task_id,
            task.scope
        );
    }
    Ok(())
}

fn plan(bytes: &[u8], recording_id: &str) -> Result<Plan> {
    let mut plan: Regression = serde_yaml::from_slice(bytes).context("parse regression plan")?;
    ensure!(plan.version == 1, "unsupported regression plan version");
    let mut result = Plan::default();
    if let Some(recording) = plan.recordings.remove(recording_id) {
        for correction in recording.dependency_ownership {
            ensure!(
                !correction.dependency_seqs.is_empty(),
                "empty ownership correction"
            );
            for sequence in correction.dependency_seqs {
                let primary = correction.case_request_seq;
                ensure!(
                    primary > 0 && primary < sequence,
                    "dependency {sequence} must follow its Case {primary}"
                );
                ensure!(
                    result.dependencies.insert(sequence, primary).is_none(),
                    "duplicate ownership correction for dependency {sequence}"
                );
            }
        }
        result.generated_sites = recording.generated_sites;
        result.mysql_binary_literals = recording.mysql_binary_literals;
        result.missing_http_exchanges = recording.missing_http_exchanges;
        result.missing_cache_operations = recording.missing_cache_operations;
        result
            .missing_cache_operations
            .sort_by_key(|r| r.evidence_seq);
        result.generated_inputs = recording.generated_inputs;
        result.generated_inputs.sort_by_key(|r| r.evidence_seq);
        result.task_parents = recording.task_parents;
        result.task_paths = recording.task_paths;
        for task in recording.task_ownership {
            ensure!(
                !task.source_task_id.is_nil() && task.case_request_seq > 0,
                "task ownership correction requires a task ID and Case request"
            );
            ensure!(
                result
                    .task_ownership
                    .insert(task.source_task_id, task.case_request_seq)
                    .is_none(),
                "duplicate ownership correction for Source task {}",
                task.source_task_id
            );
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_retry_requires_new_evidence_at_the_failed_sequence() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path().join(".traffic-e2e");
        std::fs::create_dir_all(&dir)?;
        let report = dir.join("report.json");
        std::fs::write(
            root.path().join(PATH),
            "version: 1\nrecordings:\n  '42':\n    mysql_binary_literals: [{request_seq: 12, base64: '/w=='}]\n",
        )?;
        assert!(added_mysql_literal(root.path(), &report, "42", 12)?);
        assert!(!added_mysql_literal(root.path(), &report, "42", 13)?);
        assert!(!added_mysql_literal(root.path(), &report, "43", 12)?);
        std::fs::write(
            dir.join(FROZEN_FILE),
            serde_json::to_vec(&serde_json::json!({
                "recording_id":"42","recording_epoch":Uuid::nil(),"dependencies":{},"restored_mysql":{"12":"restored"}
            }))?,
        )?;
        assert!(!added_mysql_literal(root.path(), &report, "42", 12)?);
        Ok(())
    }

    #[test]
    fn added_sample_is_scoped_to_the_recording_and_site() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path().join(".traffic-e2e");
        std::fs::create_dir_all(&dir)?;
        let report = dir.join("report.json");
        std::fs::write(
            root.path().join(PATH),
            br#"version: 1
recordings:
  "42":
    generated_inputs:
      - case_request_seq: 1
        evidence_seq: 2
        site: test.day
        source: {kind: literal, input: {format: integer, value: 3}}
"#,
        )?;
        assert!(added_sample_at(root.path(), &report, "42", 2, None)?);
        assert!(!added_sample_at(root.path(), &report, "42", 3, None)?);
        assert!(added_sample(root.path(), &report, "42", "test.day")?);
        assert!(!added_sample(root.path(), &report, "42", "other")?);
        assert!(!added_sample(root.path(), &report, "43", "test.day")?);
        let rows = prepare(root.path(), "42")?.generated_inputs;
        std::fs::write(
            dir.join(FROZEN_FILE),
            serde_json::to_vec(&serde_json::json!({
                "recording_id":"42","recording_epoch":Uuid::nil(),"dependencies":{},"generated_inputs":rows
            }))?,
        )?;
        assert!(!added_sample(root.path(), &report, "42", "test.day")?);
        let path = root.path().join(PATH);
        let original = std::fs::read_to_string(&path)?;
        let anchored = original.replace(
            "site: test.day",
            "site: test.day\n        before_observation: 100",
        );
        std::fs::write(&path, anchored)?;
        assert!(added_sample_at(root.path(), &report, "42", 3, Some(1))?);
        assert!(!added_sample_at(root.path(), &report, "42", 3, Some(9))?);
        assert!(!added_sample_at(root.path(), &report, "42", 3, None)?);
        assert!(!added_sample_at(root.path(), &report, "42", 1, Some(1))?);
        std::fs::write(&path, &original)?;
        let extra = "extra generated input test.day for Process, task None";
        assert!(!crate::execution_identity::added_generated_input(
            root.path(),
            &report,
            "42",
            extra,
            9,
            None
        )?);
        std::fs::write(
            &path,
            original
                .replace("site: test.day", "site: test.day\n        repeat: 2")
                .replace("format: integer", "format: unix_seconds"),
        )?;
        assert!(!crate::execution_identity::added_generated_input(
            root.path(),
            &report,
            "42",
            extra,
            9,
            None
        )?);
        std::fs::write(
            &path,
            original.replace("site: test.day", "site: test.day\n        repeat: 2"),
        )?;
        assert!(crate::execution_identity::added_generated_input(
            root.path(),
            &report,
            "42",
            extra,
            9,
            None
        )?);
        let rebound = original.replace(
            "case_request_seq: 1",
            "source_task_id: 11111111-1111-4111-8111-111111111111",
        );
        std::fs::write(&path, &rebound)?;
        assert!(added_sample(root.path(), &report, "42", "test.day")?);
        for modified in [
            rebound.replace("value: 3", "value: 4"),
            rebound.replace("evidence_seq: 2", "evidence_seq: 3"),
        ] {
            std::fs::write(&path, modified)?;
            assert!(!added_sample(root.path(), &report, "42", "test.day")?);
        }
        Ok(())
    }

    #[test]
    fn task_parent_retry_requires_new_binding_at_failure() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path().join(".traffic-e2e");
        std::fs::create_dir_all(&dir)?;
        let report = dir.join("report.json");
        let id = Uuid::new_v4();
        std::fs::write(
            root.path().join(PATH),
            format!(
                "version: 1\nrecordings:\n  '42':\n    task_parents:\n      - source_task_id: {id}\n        parent_path: worker\n        evidence_seq: 9\n"
            ),
        )?;
        assert!(added_task_parent(root.path(), &report, "42", 9)?);
        assert!(!added_task_parent(root.path(), &report, "42", 8)?);
        assert!(!added_task_parent(root.path(), &report, "43", 9)?);
        let binding = InheritedTask {
            scope: RequestScope::Process,
            task_id: id,
            owner: Uuid::new_v4(),
        };
        std::fs::write(
            dir.join(FROZEN_FILE),
            serde_json::to_vec(&serde_json::json!({
                "recording_id":"42","recording_epoch":Uuid::nil(),"dependencies":{},"inherited_tasks":[binding]
            }))?,
        )?;
        assert!(!added_task_parent(root.path(), &report, "42", 9)?);
        Ok(())
    }

    #[test]
    fn regression_plan_read_is_bounded() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join(PATH);
        std::fs::create_dir_all(path.parent().unwrap())?;
        let file = File::create(path)?;
        file.set_len(LIMIT)?;
        assert_eq!(read(root.path())?.unwrap().len() as u64, LIMIT);
        file.set_len(LIMIT + 1)?;
        assert!(read(root.path()).unwrap_err().to_string().contains(PATH));
        Ok(())
    }

    #[test]
    fn missing_http_is_scoped_to_one_recording() -> Result<()> {
        let yaml = br#"
version: 1
recordings:
  "42":
    missing_http_exchanges:
      - case_request_seq: 7
        after_response_seq: 9
        before_request_seq: 11
        provenance: derived
        request:
          authority: "192.0.2.7:8080"
          method: POST
          path: /probe
          headers: {content-type: application/json}
          body: '{}'
        response: {status: 200, body: '{}'}
"#;
        assert!(plan(yaml, "43")?.missing_http_exchanges.is_empty());
        let plan = plan(yaml, "42")?;
        assert_eq!(plan.missing_http_exchanges.len(), 1);
        let root = tempfile::tempdir()?;
        let dir = root.path().join(".traffic-e2e");
        std::fs::create_dir_all(&dir)?;
        let report = dir.join("report.json");
        std::fs::write(root.path().join(PATH), yaml)?;
        assert!(added_http_exchange(root.path(), &report, "42", 11)?);
        assert!(!added_http_exchange(root.path(), &report, "42", 9)?);
        assert!(!added_http_exchange(root.path(), &report, "43", 11)?);
        std::fs::write(
            dir.join(FROZEN_FILE),
            serde_json::to_vec(&serde_json::json!({
                "recording_id":"42","recording_epoch":Uuid::nil(),"dependencies":{},
                "missing_http_exchanges":plan.missing_http_exchanges
            }))?,
        )?;
        assert!(!added_http_exchange(root.path(), &report, "42", 11)?);
        Ok(())
    }

    #[test]
    fn inherited_tasks_stop_at_the_nearest_named_task_and_scope() -> Result<()> {
        let scope = RequestScope::Process;
        let case = RequestScope::Case {
            case_id: Uuid::from_u128(88),
        };
        let [root, child, leaf, other, worker, job] = [1, 2, 3, 4, 5, 6].map(Uuid::from_u128);
        let tasks = [
            NamedTask {
                scope,
                task_id: root,
                path: "service".into(),
            },
            NamedTask {
                scope,
                task_id: worker,
                path: "service/worker".into(),
            },
        ];
        let mut missing = HashMap::new();
        assert!(restore_parent(&mut missing, &tasks, worker, "service").is_err());
        assert!(restore_parent(&mut missing, &tasks, child, "unknown").is_err());
        restore_parent(&mut missing, &tasks, child, "service")?;
        assert!(restore_parent(&mut missing, &tasks, child, "service/worker").is_err());
        assert_eq!(missing[&(scope, child)], root);
        let mut parents = HashMap::from([
            ((scope, child), root),
            ((scope, leaf), child),
            ((case, other), root),
            ((scope, worker), root),
            ((scope, job), worker),
        ]);
        let resolved = inherit_tasks(&tasks, &parents, &BTreeMap::new())?;
        assert_eq!(
            resolved
                .iter()
                .map(|t| (t.task_id, t.owner))
                .collect::<Vec<_>>(),
            vec![(child, root), (leaf, root), (job, worker)]
        );
        parents.insert((scope, child), leaf);
        assert!(inherit_tasks(&tasks, &parents, &BTreeMap::new()).is_err());
        Ok(())
    }

    #[test]
    fn corrections_are_scoped_to_one_recording() -> Result<()> {
        let yaml = b"version: 1\nrecordings:\n  '123':\n    dependency_ownership:\n      - case_request_seq: 10\n        dependency_seqs: [12, 14]\n";
        assert_eq!(plan(yaml, "123")?.dependencies, [(12, 10), (14, 10)].into());
        assert!(plan(yaml, "456")?.dependencies.is_empty());
        Ok(())
    }

    #[test]
    fn ownership_entries_accept_only_one_source_selector() -> Result<()> {
        let task = Uuid::new_v4();
        let yaml = format!(
            "version: 1\nrecordings:\n  '123':\n    task_ownership:\n      - source_task_id: {task}\n        case_request_seq: 10\n"
        );
        assert_eq!(
            plan(yaml.as_bytes(), "123")?.task_ownership,
            [(task, 10)].into()
        );
        assert!(
            plan(
                format!("{yaml}        dependency_seqs: [12]\n").as_bytes(),
                "123"
            )
            .is_err()
        );
        let yaml = format!(
            "version: 1\nrecordings:\n  '123':\n    dependency_ownership:\n      - case_request_seq: 10\n        dependency_seqs: [12]\n        source_task_id: {task}\n"
        );
        assert!(plan(yaml.as_bytes(), "123").is_err());
        Ok(())
    }

    #[test]
    fn duplicate_and_out_of_order_corrections_are_rejected() {
        for seqs in ["12, 12", "9, 12"] {
            let yaml = format!(
                "version: 1\nrecordings:\n  '123':\n    dependency_ownership:\n      - case_request_seq: 10\n        dependency_seqs: [{seqs}]\n"
            );
            assert!(plan(yaml.as_bytes(), "123").is_err());
        }
    }
}
