//! Select implementation work from Case identities and specific findings.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufReader, ErrorKind},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use traffic_engine_config::config::api_catalog::{self, ApiCatalog};
use traffic_model::{
    observation::{RequestObservation, RequestScope},
    recording::identity::IdentityKind,
};
use traffic_recording_store::{
    session::{
        self, CaseWorkOwner, PrimaryRoute,
        ownership::{FROZEN_FILE, OwnershipOverrides},
    },
    session_records::find_dependency,
    source::recording,
};

use super::WindowOwner;

const WINDOW_MICROS: u64 = 60_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseAssignment {
    pub api: String,
    pub group: String,
    pub scope: String,
    pub request_seq: u64,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub findings: BTreeSet<u64>,
}

pub struct CaseDispatch {
    pub through_sequence: u64,
    pub window_end_micros: u64,
    pub cases: Vec<CaseAssignment>,
    pub findings: BTreeMap<u64, Option<WindowOwner>>,
    pub exchanges: BTreeMap<u64, u64>,
}

pub fn case_dispatch(
    target: &Path,
    recording_root: &Path,
    frontier: u64,
    findings: &BTreeSet<u64>,
    confirmed_cases: &BTreeSet<u64>,
    previous_window_end_micros: Option<u64>,
    report: &Path,
) -> Result<CaseDispatch> {
    let frozen = report.with_file_name(FROZEN_FILE);
    let corrections: Option<OwnershipOverrides> = match File::open(&frozen) {
        Ok(file) => Some(serde_json::from_reader(BufReader::new(file))?),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error).with_context(|| format!("open {}", frozen.display())),
    };
    let (_, manifest) = recording::manifest(recording_root)?;
    if let Some(corrections) = &corrections {
        ensure!(
            manifest.run_id == corrections.recording_id
                && manifest.run_epoch == corrections.recording_epoch,
            "Case ownership corrections belong to another recording"
        );
    }
    let catalog = ApiCatalog::load(&target.join(api_catalog::PATH))?.unwrap_or_default();
    let patterns = catalog.case_paths();
    let mut selected = BTreeSet::new();
    let source = session::source_case_work(
        recording_root,
        frontier,
        WINDOW_MICROS,
        previous_window_end_micros,
        findings,
        |request, route| {
            if confirmed_cases.contains(&request) {
                return false;
            }
            let Some((api, _)) = route_owner(&catalog, &patterns, route) else {
                return false;
            };
            selected.insert(api)
        },
    )?;
    let mut requests = source.requests;
    let mut request_findings = BTreeMap::<u64, BTreeSet<u64>>::new();
    let mut direct = BTreeMap::new();
    let mut exchanges = BTreeMap::new();
    let mut dependency_owners = BTreeMap::<u64, DispatchOwner>::new();
    let focused: BTreeSet<_> = findings
        .iter()
        .chain(source.owners.keys())
        .copied()
        .collect();
    for sequence in focused {
        let recorded = source.owners.get(&sequence);
        if let Some(owner) = recorded {
            let resolve = || {
                resolve_owner(
                    recording_root,
                    manifest.run_epoch,
                    owner,
                    corrections.as_ref(),
                )
            };
            let resolved = if let CaseWorkOwner::Dependency {
                sequence: admission,
                ..
            } = owner
            {
                exchanges.insert(sequence, *admission);
                match dependency_owners.entry(*admission) {
                    std::collections::btree_map::Entry::Occupied(entry) => entry.get().clone(),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(resolve()?).clone()
                    }
                }
            } else {
                resolve()?
            };
            match resolved {
                DispatchOwner::Case(request) => {
                    if let std::collections::btree_map::Entry::Vacant(entry) =
                        requests.entry(request)
                    {
                        let route = session::first_primary_request(
                            recording_root,
                            request..=request,
                            |_| true,
                        )?
                        .with_context(|| {
                            format!("find corrected primary Source request {request}")
                        })?;
                        entry.insert(route.route);
                    }
                    request_findings
                        .entry(request)
                        .or_default()
                        .insert(sequence);
                    continue;
                }
                DispatchOwner::Direct(owner) => {
                    direct.insert(sequence, owner);
                    continue;
                }
            }
        }
        direct.insert(sequence, None);
    }
    let mut cases = Vec::new();
    for (request_seq, route) in requests {
        let evidence = request_findings.remove(&request_seq).unwrap_or_default();
        let Some((api, owner)) = route_owner(&catalog, &patterns, &route) else {
            direct.extend(evidence.into_iter().map(|sequence| (sequence, None)));
            continue;
        };
        direct.extend(evidence.iter().map(|&seq| (seq, Some(owner.clone()))));
        cases.push(CaseAssignment {
            api,
            group: owner.group.expect("catalogued group"),
            scope: owner.scope,
            request_seq,
            findings: evidence,
        });
    }
    Ok(CaseDispatch {
        through_sequence: source.through_sequence,
        window_end_micros: source.window_end_micros,
        cases,
        findings: direct,
        exchanges,
    })
}

fn route_owner(
    catalog: &ApiCatalog,
    patterns: &[String],
    route: &PrimaryRoute,
) -> Option<(String, WindowOwner)> {
    let pattern = api_catalog::matching_case_pattern(patterns, &route.path)?;
    let group = catalog.routes().get(pattern)?.clone();
    Some((
        format!("{} {pattern}", route.method),
        WindowOwner {
            scope: format!("api:{pattern}"),
            group: Some(group),
        },
    ))
}

#[derive(Clone)]
enum DispatchOwner {
    Case(u64),
    Direct(Option<WindowOwner>),
}

fn resolve_owner(
    recording: &Path,
    epoch: uuid::Uuid,
    owner: &CaseWorkOwner,
    corrections: Option<&OwnershipOverrides>,
) -> Result<DispatchOwner> {
    match owner {
        CaseWorkOwner::Request(request) => Ok(DispatchOwner::Case(*request)),
        CaseWorkOwner::Startup => Ok(DispatchOwner::Direct(Some(process_owner("startup")))),
        CaseWorkOwner::Shutdown => Ok(DispatchOwner::Direct(Some(process_owner("shutdown")))),
        CaseWorkOwner::ProcessTask(id) => Ok(task_owner(corrections, RequestScope::Process, *id)),
        CaseWorkOwner::Dependency { sequence, owner } => {
            if let Some(case) = corrections.and_then(|plan| plan.dependencies.get(sequence)) {
                return Ok(DispatchOwner::Case(case.case_request_seq));
            }
            if let Some(owner) = owner {
                return resolve_owner(recording, epoch, owner, corrections);
            }
            let Some(value) = find_dependency(recording, *sequence)? else {
                return Ok(DispatchOwner::Direct(None));
            };
            let Some(meta) = value.get("observation").filter(|meta| !meta.is_null()) else {
                return Ok(DispatchOwner::Direct(None));
            };
            let meta: RequestObservation = serde_json::from_value(meta.clone())?;
            if let RequestScope::Case { case_id } = meta.scope
                && let Some(request) = IdentityKind::Case.sequence(epoch, case_id)
            {
                return Ok(DispatchOwner::Case(request));
            }
            Ok(task_owner(corrections, meta.scope, meta.task_id))
        }
    }
}

fn task_owner(
    corrections: Option<&OwnershipOverrides>,
    scope: RequestScope,
    task_id: uuid::Uuid,
) -> DispatchOwner {
    let Some(plan) = corrections else {
        return DispatchOwner::Direct(None);
    };
    if let Some(case) = plan.task_ownership.get(&task_id) {
        return DispatchOwner::Case(case.case_request_seq);
    }
    let task = plan
        .task_paths
        .iter()
        .find(|task| task.scope == scope && task.task_id == task_id);
    DispatchOwner::Direct(task.map(|task| {
        let name = task.path.split('/').next().expect("validated task path");
        let group = format!("task.{}", name.replace(':', "-"));
        let group = api_catalog::validate_group(&group).is_ok().then_some(group);
        WindowOwner {
            scope: format!("job:{}", task.path),
            group,
        }
    }))
}

fn process_owner(name: &str) -> WindowOwner {
    WindowOwner {
        scope: name.to_owned(),
        group: Some(name.to_owned()),
    }
}
