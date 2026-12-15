//! Read and verify the sealed Source observations once for managed Replay.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs::File,
    io::{BufRead, BufReader, ErrorKind, Read},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use traffic_model::observation::{
    RequestObservation, RequestScope,
    local_cache::{LocalCacheEvent, SOURCE_OBSERVATIONS},
    task::NamedTask,
};
use traffic_recording_store::source::recording;
use uuid::Uuid;

use crate::replay_cache::plan::{CachePlan, Plan};

const MAX_FRAME_BYTES: usize = 4096;

#[derive(Deserialize)]
struct Row<'a> {
    sequence: u64,
    #[serde(borrow)]
    event: Observation<'a>,
}

#[derive(Deserialize)]
struct Observation<'a> {
    #[serde(borrow)]
    kind: Option<&'a str>,
    #[serde(borrow)]
    phase: Option<&'a str>,
    context: RequestObservation,
    local_cache: Option<LocalCacheEvent>,
    task_path: Option<String>,
    parent_task_id: Option<Uuid>,
}

#[derive(Debug, Default)]
pub(crate) struct Plans {
    pub(crate) cache: Plan,
    pub(crate) tasks: Vec<NamedTask>,
    pub(crate) parents: HashMap<(RequestScope, Uuid), Uuid>,
    pub(crate) declared_process_tasks: BTreeSet<Uuid>,
    pub(crate) cases_by_task: HashMap<Uuid, HashSet<Uuid>>,
}

pub(crate) fn load(recording_root: &Path, corrected_tasks: &BTreeSet<Uuid>) -> Result<Plans> {
    let (root, manifest) = recording::manifest(recording_root)?;
    let identity = manifest
        .files
        .iter()
        .find(|file| file.path == SOURCE_OBSERVATIONS);
    let file = match File::open(root.join(SOURCE_OBSERVATIONS)) {
        Ok(file) => file,
        Err(error) if identity.is_none() && error.kind() == ErrorKind::NotFound => {
            return Ok(Plans::default());
        }
        Err(error) => return Err(error).context("open sealed Source observations"),
    };
    let mut reader = BufReader::new(file);
    let mut hash = Sha256::new();
    let mut bytes = 0_u64;
    let mut line = Vec::new();
    let mut previous = 0;
    let mut cache = CachePlan::default();
    let mut tasks = Vec::new();
    let mut parents = HashMap::new();
    let mut declared_process_tasks = BTreeSet::new();
    let mut cases_by_task = HashMap::<_, HashSet<_>>::new();
    loop {
        line.clear();
        if (&mut reader)
            .take(MAX_FRAME_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            break;
        }
        ensure!(
            line.len() <= MAX_FRAME_BYTES && line.ends_with(b"\n"),
            "invalid Source observation frame length"
        );
        hash.update(&line);
        bytes += line.len() as u64;
        let row: Row<'_> = serde_json::from_slice(&line).context("decode Source observation")?;
        ensure!(
            row.sequence > previous,
            "Source observations are out of order"
        );
        previous = row.sequence;
        let start = row.event.kind == Some("task") && row.event.phase == Some("start");
        if corrected_tasks.contains(&row.event.context.task_id) {
            let task_id = row.event.context.task_id;
            match row.event.context.scope {
                RequestScope::Process if start => {
                    declared_process_tasks.insert(task_id);
                }
                RequestScope::Case { case_id } => {
                    cases_by_task.entry(task_id).or_default().insert(case_id);
                }
                RequestScope::Process => {}
            }
        }
        if start
            && row.event.task_path.is_none()
            && let Some(parent) = row.event.parent_task_id
        {
            let ctx = row.event.context;
            ensure!(
                parents
                    .insert((ctx.scope, ctx.task_id), parent)
                    .is_none_or(|existing| existing == parent),
                "conflicting Source task parents"
            );
        }
        if let Some(path) = row.event.task_path {
            ensure!(start, "task path requires a Source task start");
            let task = NamedTask {
                scope: row.event.context.scope,
                task_id: row.event.context.task_id,
                path,
            };
            task.validate()?;
            tasks.push(task);
        }
        if let Some(event) = row.event.local_cache {
            cache.push(row.sequence, row.event.context.scope, event)?;
        }
    }
    if let Some(identity) = identity {
        ensure!(
            identity.length == bytes && identity.sha256 == format!("{:x}", hash.finalize()),
            "Source observations no longer match the sealed recording"
        );
    } else {
        ensure!(
            cache.plan.is_empty()
                && tasks.is_empty()
                && parents.is_empty()
                && declared_process_tasks.is_empty()
                && cases_by_task.is_empty(),
            "Source cache and task observations are not sealed"
        );
    }
    Ok(Plans {
        cache: cache.plan,
        tasks,
        parents,
        declared_process_tasks,
        cases_by_task,
    })
}
