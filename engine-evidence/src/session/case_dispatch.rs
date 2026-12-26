//! Select implementation work from Case identities and specific findings.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::File,
    io::{BufReader, ErrorKind},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use traffic_engine_config::config::api_catalog::{self, ApiCatalog};
pub use traffic_model::observation::generated::diagnosis::{
    Failure as GeneratedFailure, Problem as GeneratedProblem,
};
use traffic_model::{observation::RequestScope, recording::identity::IdentityKind};
use traffic_recording_store::session::{
    self, CaseWorkOwner, PrimaryRoute,
    ownership::{FROZEN_FILE, OwnershipOverrides},
};

use super::WindowOwner;

/// Interpret the typed subdocument at the Replay report boundary.
/// Unknown or incomplete evidence cannot change the owner of a failure.
pub fn generated_failure(failure: Option<&serde_json::Value>) -> Option<GeneratedFailure> {
    let context = GeneratedFailure::deserialize(failure?.get("generated_context")?).ok()?;
    let allowed = if context.kind == GeneratedProblem::Unconsumed {
        7
    } else {
        4
    };
    if context.other_sites.len() > allowed
        || std::iter::once(&context.focus)
            .chain(&context.other_sites)
            .any(|site| {
                traffic_model::observation::generated::validate_site(&site.site).is_err()
                    || site.case_request_seq == Some(0)
                    || site.next_evidence_seq.is_some() && site.next_observation.is_some()
                    || site.last_evidence_seq.is_some() && site.last_observation.is_some()
            })
    {
        return None;
    }
    Some(context)
}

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
    pub cases: Vec<CaseAssignment>,
    pub findings: BTreeMap<u64, Option<WindowOwner>>,
    pub exchanges: BTreeMap<u64, u64>,
}

pub fn case_dispatch(
    target: &Path,
    recording_root: &Path,
    frontier: u64,
    findings: &BTreeSet<u64>,
    report: &Path,
    generated: Option<&GeneratedFailure>,
) -> Result<CaseDispatch> {
    let frozen = report.with_file_name(FROZEN_FILE);
    let corrections: Option<OwnershipOverrides> = match File::open(&frozen) {
        Ok(file) => Some(serde_json::from_reader(BufReader::new(file))?),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error).with_context(|| format!("open {}", frozen.display())),
    };
    let catalog = ApiCatalog::load(&target.join(api_catalog::PATH))?.unwrap_or_default();
    let patterns = catalog.case_paths();
    let tasks = std::cell::LazyCell::new(|| TaskOwners::new(corrections.as_ref()));
    // A generated process draw may have failed while an unrelated API
    // request was pending. Its named worker is the direct repair owner.
    let process = generated
        .filter(|g| g.focus.scope == RequestScope::Process)
        .and_then(|g| g.focus.source_task_id)
        .and_then(|id| tasks.owner(RequestScope::Process, id));
    let mut selected;
    let interested = if process.is_some() {
        selected = findings.clone();
        selected.remove(&frontier);
        &selected
    } else {
        findings
    };
    let source =
        session::source_case_work(recording_root, frontier, interested, corrections.as_ref())?;
    if let Some(failure) = generated {
        validate_case_owners(&source, failure)?;
    }
    let mut request_findings = BTreeMap::<u64, BTreeSet<u64>>::new();
    let mut direct = BTreeMap::new();
    let mut exchanges = BTreeMap::new();
    for sequence in findings {
        if !source.items.contains_key(sequence) {
            direct.insert(*sequence, None);
        }
    }
    for (sequence, item) in source.items {
        if let Some(admission) = item.admission {
            exchanges.insert(sequence, admission);
        }
        let dispatch = match item.owner {
            Some(CaseWorkOwner::Request(request)) => {
                request_findings
                    .entry(request)
                    .or_default()
                    .insert(sequence);
                continue;
            }
            Some(CaseWorkOwner::Startup) => Some(process_owner("startup")),
            Some(CaseWorkOwner::Shutdown) => Some(process_owner("shutdown")),
            Some(CaseWorkOwner::Task(scope, id)) => tasks.owner(scope, id),
            None => None,
        };
        direct.insert(sequence, dispatch);
    }
    let mut cases = Vec::new();
    for (request_seq, evidence) in request_findings {
        let route = source
            .requests
            .get(&request_seq)
            .context("missing selected Case route")?;
        let Some((api, owner)) = route_owner(&catalog, &patterns, route) else {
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
    if let Some(owner) = process {
        direct.insert(frontier, Some(owner));
    }
    Ok(CaseDispatch {
        through_sequence: source.through_sequence,
        cases,
        findings: direct,
        exchanges,
    })
}

fn validate_case_owners(work: &session::SourceCaseWork, failure: &GeneratedFailure) -> Result<()> {
    let unconsumed = failure
        .other_sites
        .iter()
        .filter(|_| failure.kind == GeneratedProblem::Unconsumed);
    for site in std::iter::once(&failure.focus).chain(unconsumed) {
        let Some(seq) = site.case_request_seq else {
            continue;
        };
        let actual = match site.scope {
            RequestScope::Case { case_id } => {
                IdentityKind::Case.sequence(work.recording_epoch, case_id)
            }
            RequestScope::Process => None,
        };
        let primary = match work.items.get(&seq).and_then(|item| item.owner) {
            Some(CaseWorkOwner::Request(request)) => request == seq,
            Some(CaseWorkOwner::Startup) => true,
            _ => false,
        };
        ensure!(
            actual == Some(seq) && primary,
            "generated input owner is not a primary Case in the selected recording"
        );
    }
    Ok(())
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

struct TaskOwners<'a> {
    paths: HashMap<(RequestScope, uuid::Uuid), &'a str>,
    inherited: HashMap<(RequestScope, uuid::Uuid), uuid::Uuid>,
}

impl<'a> TaskOwners<'a> {
    fn new(plan: Option<&'a OwnershipOverrides>) -> Self {
        let mut paths = HashMap::new();
        let mut inherited = HashMap::new();
        if let Some(plan) = plan {
            for task in &plan.task_paths {
                paths
                    .entry((task.scope, task.task_id))
                    .or_insert(task.path.as_str());
            }
            for task in &plan.inherited_tasks {
                inherited
                    .entry((task.scope, task.task_id))
                    .or_insert(task.owner);
            }
        }
        Self { paths, inherited }
    }

    fn owner(&self, scope: RequestScope, id: uuid::Uuid) -> Option<WindowOwner> {
        let id = self.inherited.get(&(scope, id)).copied().unwrap_or(id);
        let path = self.paths.get(&(scope, id))?;
        let name = path.split('/').next().expect("validated task path");
        let group = format!("task.{}", name.replace(':', "-"));
        let group = api_catalog::validate_group(&group).is_ok().then_some(group);
        Some(WindowOwner {
            scope: format!("job:{path}"),
            group,
        })
    }
}

fn process_owner(name: &str) -> WindowOwner {
    WindowOwner {
        scope: name.to_owned(),
        group: Some(name.to_owned()),
    }
}
