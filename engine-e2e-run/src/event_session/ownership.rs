//! Resolve recording-local ownership corrections before starting Replay.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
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
use traffic_recording_store::session::{
    self, ReplayEvents,
    ownership::{CaseOwner, FROZEN_FILE, OwnershipOverrides},
};
use uuid::Uuid;

const PATH: &str = ".traffic-e2e/regression.yaml";
const LIMIT: u64 = 1024 * 1024;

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
    dependency_ownership: Vec<Ownership>,
    #[serde(default)]
    task_paths: Vec<TaskPathCorrection>,
    #[serde(default)]
    task_ownership: Vec<WholeTaskCorrection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WholeTaskCorrection {
    source_task_id: Uuid,
    case_request_seq: u64,
}

#[derive(Default)]
pub(super) struct Plan {
    dependencies: BTreeMap<u64, Owner>,
    task_paths: Vec<TaskPathCorrection>,
    task_ownership: BTreeMap<Uuid, u64>,
}

impl Plan {
    pub(super) fn corrected_task_ids(&self) -> BTreeSet<Uuid> {
        self.task_ownership
            .keys()
            .copied()
            .chain(
                self.dependencies
                    .values()
                    .filter_map(|owner| owner.case_task_id),
            )
            .collect()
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
    case_task_id: Option<Uuid>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Owner {
    case_request_seq: u64,
    case_task_id: Option<Uuid>,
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
        "regression plan exceeds size limit"
    );
    Ok(Some(bytes))
}

pub(super) fn prepare(target: &Path, recording_id: &str) -> Result<Plan> {
    match read(target)? {
        Some(bytes) => plan(&bytes, recording_id),
        None => Ok(Plan::default()),
    }
}

pub(super) fn freeze(
    plan: Plan,
    recording: &Path,
    tape: &ReplayEvents,
    reports: &Path,
    observations: &mut crate::source_observations::Plans,
) -> Result<()> {
    let Plan {
        dependencies,
        task_paths,
        task_ownership,
    } = plan;
    let mut named_tasks = std::mem::take(&mut observations.tasks);
    if dependencies.is_empty()
        && task_paths.is_empty()
        && task_ownership.is_empty()
        && named_tasks.is_empty()
    {
        return Ok(());
    }
    let ids = case_ids(
        recording,
        dependencies
            .values()
            .map(|owner| owner.case_request_seq)
            .chain(task_paths.iter().filter_map(|task| task.case_request_seq))
            .chain(task_ownership.values().copied())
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
                    task_id: None,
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
    let overrides = OwnershipOverrides {
        recording_id: tape.run_id().to_owned(),
        recording_epoch: tape.recording_epoch(),
        dependencies: dependencies
            .into_iter()
            .map(|(sequence, owner)| {
                let case_id = ids[&owner.case_request_seq];
                if let Some(task_id) = owner.case_task_id {
                    ensure!(
                        observations.cases_by_task.get(&task_id).is_some_and(|cases| cases.contains(&case_id)),
                        "ownership correction {sequence} references task {task_id} outside its Source Case"
                    );
                }
                Ok((
                    sequence,
                    CaseOwner {
                        case_request_seq: owner.case_request_seq,
                        case_id,
                        task_id: owner.case_task_id,
                    },
                ))
            })
            .collect::<Result<_>>()?,
        task_paths: named_tasks,
        task_ownership,
    };
    std::fs::write(
        reports.join(FROZEN_FILE),
        serde_json::to_vec_pretty(&overrides)?,
    )?;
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
                correction.case_task_id.is_none_or(|task| !task.is_nil()),
                "ownership correction requires a valid Case task ID"
            );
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
                    result
                        .dependencies
                        .insert(
                            sequence,
                            Owner {
                                case_request_seq: primary,
                                case_task_id: correction.case_task_id,
                            }
                        )
                        .is_none(),
                    "duplicate ownership correction for dependency {sequence}"
                );
            }
        }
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
    fn corrections_are_scoped_to_one_recording() -> Result<()> {
        let yaml = b"version: 1\nrecordings:\n  '123':\n    dependency_ownership:\n      - case_request_seq: 10\n        dependency_seqs: [12, 14]\n";
        let owner = Owner {
            case_request_seq: 10,
            case_task_id: None,
        };
        assert_eq!(
            plan(yaml, "123")?.dependencies,
            [(12, owner), (14, owner)].into()
        );
        assert!(plan(yaml, "456")?.dependencies.is_empty());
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
