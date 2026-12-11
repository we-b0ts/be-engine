//! Resolve recording-local ownership corrections before starting Replay.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use traffic_model::session::SessionEvent;
use traffic_recording_store::session::{
    self, ReplayEvents,
    ownership::{CaseOwner, FROZEN_FILE, OwnershipOverrides},
};

mod tasks;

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
    task_anchors: Vec<tasks::Anchors>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ownership {
    case_request_seq: u64,
    dependency_seqs: Vec<u64>,
    task_request_seq: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Owner {
    case_request_seq: u64,
    task_request_seq: Option<u64>,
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

pub(super) fn freeze(
    target: &Path,
    recording: &Path,
    tape: &ReplayEvents,
    reports: &Path,
) -> Result<()> {
    let Some(bytes) = read(target)? else {
        return Ok(());
    };
    let (plan, anchors) = plan(&bytes, tape.run_id())?;
    if plan.is_empty() && anchors.is_empty() {
        return Ok(());
    }
    let ids = case_ids(
        recording,
        plan.values().map(|owner| owner.case_request_seq).collect(),
    )?;
    let mut tasks = BTreeMap::new();
    let overrides = OwnershipOverrides {
        recording_id: tape.run_id().to_owned(),
        recording_epoch: tape.recording_epoch(),
        dependencies: plan
            .into_iter()
            .map(|(sequence, owner)| {
                let case_id = ids[&owner.case_request_seq];
                let task_id = owner
                    .task_request_seq
                    .map(|task_seq| {
                        if let Some(&id) = tasks.get(&(case_id, task_seq)) {
                            return Ok::<_, anyhow::Error>(id);
                        }
                        let id = tasks::case_task(recording, case_id, task_seq)?;
                        tasks.insert((case_id, task_seq), id);
                        Ok(id)
                    })
                    .transpose()?;
                Ok((
                    sequence,
                    CaseOwner {
                        case_request_seq: owner.case_request_seq,
                        case_id,
                        task_id,
                    },
                ))
            })
            .collect::<Result<_>>()?,
        task_anchors: tasks::resolve(recording, anchors)?,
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

fn plan(bytes: &[u8], recording_id: &str) -> Result<(BTreeMap<u64, Owner>, Vec<tasks::Anchors>)> {
    let mut plan: Regression = serde_yaml::from_slice(bytes).context("parse regression plan")?;
    ensure!(plan.version == 1, "unsupported regression plan version");
    let mut dependencies = BTreeMap::new();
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
                    dependencies
                        .insert(
                            sequence,
                            Owner {
                                case_request_seq: primary,
                                task_request_seq: correction.task_request_seq,
                            }
                        )
                        .is_none(),
                    "duplicate ownership correction for dependency {sequence}"
                );
                if let Some(task) = correction.task_request_seq {
                    ensure!(
                        primary < task && task < sequence,
                        "task anchor {task} must follow Case {primary} and precede dependency {sequence}"
                    );
                }
            }
        }
        return Ok((dependencies, recording.task_anchors));
    }
    Ok((dependencies, Vec::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corrections_are_scoped_to_one_recording() -> Result<()> {
        let yaml = b"version: 1\nrecordings:\n  '123':\n    dependency_ownership:\n      - case_request_seq: 10\n        dependency_seqs: [12, 14]\n";
        let owner = Owner {
            case_request_seq: 10,
            task_request_seq: None,
        };
        assert_eq!(plan(yaml, "123")?.0, [(12, owner), (14, owner)].into());
        assert!(plan(yaml, "456")?.0.is_empty());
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
