use std::{
    collections::{HashMap, VecDeque},
    fs::File,
    io::{BufRead, BufReader, ErrorKind, Read},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use traffic_model::observation::{
    RequestObservation, RequestScope,
    local_cache::{CacheOperation, LocalCacheEvent, SOURCE_OBSERVATIONS},
};
use traffic_recording_store::source::recording;
use uuid::Uuid;

use super::MAX_FRAME_BYTES;

#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct CacheKey {
    pub(super) name: String,
    pub(super) digest: String,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ExpectedOperation {
    pub(super) sequence: u64,
    pub(super) case_id: Option<Uuid>,
    pub(super) operation: CacheOperation,
}

pub(super) type Plan = HashMap<CacheKey, VecDeque<ExpectedOperation>>;

#[derive(Deserialize)]
struct Row {
    sequence: u64,
    event: Observation,
}

#[derive(Deserialize)]
struct Observation {
    context: RequestObservation,
    local_cache: Option<LocalCacheEvent>,
}

pub(super) fn load(recording_root: &Path) -> Result<Plan> {
    let (root, manifest) = recording::manifest(recording_root)?;
    let identity = manifest
        .files
        .iter()
        .find(|file| file.path == SOURCE_OBSERVATIONS);
    let file = match File::open(root.join(SOURCE_OBSERVATIONS)) {
        Ok(file) => file,
        Err(error) if identity.is_none() && error.kind() == ErrorKind::NotFound => {
            return Ok(Plan::new());
        }
        Err(error) => return Err(error).context("open Source observations for LocalCache Replay"),
    };
    let mut reader = BufReader::new(file);
    let mut hash = Sha256::new();
    let mut bytes = 0_u64;
    let mut line = Vec::new();
    let mut previous = 0;
    let mut instances = HashMap::new();
    let mut plan = Plan::new();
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
        let row: Row = serde_json::from_slice(&line).context("decode Source observation")?;
        ensure!(
            row.sequence > previous,
            "Source observations are out of order"
        );
        previous = row.sequence;
        let Some(cache) = row.event.local_cache else {
            continue;
        };
        cache.validate()?;
        let instance = instances
            .entry(cache.name.clone())
            .or_insert(cache.instance_id);
        ensure!(
            *instance == cache.instance_id,
            "LocalCache {} has multiple Source instances in this recording",
            cache.name
        );
        let case_id = match row.event.context.scope {
            RequestScope::Case { case_id } => Some(case_id),
            RequestScope::Process => None,
        };
        plan.entry(CacheKey {
            name: cache.name,
            digest: cache.key_sha256,
        })
        .or_default()
        .push_back(ExpectedOperation {
            sequence: row.sequence,
            case_id,
            operation: cache.operation,
        });
    }
    if let Some(identity) = identity {
        ensure!(
            identity.length == bytes && identity.sha256 == format!("{:x}", hash.finalize()),
            "Source observations no longer match the sealed recording"
        );
    } else {
        ensure!(
            plan.is_empty(),
            "LocalCache observations are not sealed; record with an updated Recorder"
        );
    }
    Ok(plan)
}
