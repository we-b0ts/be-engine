//! Sequential access to complete dependency cells embedded in Session rows.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use traffic_model::{
    observation::RequestObservation,
    recording::{RecordingManifest, SESSION_RECORDING_SCHEMA},
    trace::CaptureEvent,
};
use uuid::Uuid;

use crate::{
    event_format, partitions, session,
    source::{
        RecordLocation, RecordStream, digest,
        recording::{self, ReadPurpose},
    },
};

pub fn observation_path(root: &Path) -> PathBuf {
    root.join(partitions::FILES[partitions::OBSERVATIONS])
}

/// Visit request fields only for dependencies admitted to the selected Cases.
/// The admission, not temporal proximity or connection identity, establishes
/// ownership. Never read response payloads for this projection.
pub fn visit_case_requests_for_replay<T: serde::de::DeserializeOwned>(
    root: &Path,
    cases: &HashSet<Uuid>,
    protocol: &str,
    mut visit: impl FnMut(Uuid, T) -> Result<()>,
) -> Result<()> {
    if cases.is_empty() {
        return Ok(());
    }
    let (root, manifest) = recording::manifest(root)?;
    ensure!(
        manifest.schema == SESSION_RECORDING_SCHEMA && manifest.readable_session(),
        "expected a sealed Source Session"
    );
    let epoch = manifest.run_epoch;
    let terms = crate::dependency_columns::ReadTerms::open_for_replay(&root)?;
    let mut input = BufReader::with_capacity(
        65536,
        crate::session_integrity::events_with(&root, &manifest, ReadPurpose::Replay)?,
    );
    let mut segments = crate::source::segment_window::SegmentWindow::new_copying(root)
        .with_manifest(&manifest, ReadPurpose::Replay);
    let mut selected = HashMap::new();
    let mut row = Vec::new();
    while input.read_until(b'\n', &mut row)? != 0 {
        let event = event_format::Row::parse(&row)?;
        let seq = event.sequence;
        match event.kind {
            b"capture_started" => {
                if let Some(event) = event.stream_event(epoch)?
                    && let CaptureEvent::Started {
                        admitted_case: Some(case),
                        ..
                    } = event.event
                    && cases.contains(&case)
                {
                    selected.insert(seq, case);
                }
            }
            b"dependency" if !selected.is_empty() => {
                let cells = event.payload();
                if let Some(case) = selected.remove(&compact_admission(cells)?)
                    && compact_connection(cells)?.0 == protocol.as_bytes()
                {
                    let request = crate::format::PendingDependency::materialize_with_response(
                        cells,
                        epoch,
                        &terms,
                        |reference| Ok(segments.read(reference)?.to_vec()),
                        |_| false,
                    )?;
                    let request = serde_json::from_value(request)
                        .ok()
                        .context("invalid recorded request projection")?;
                    visit(case, request)?;
                }
            }
            _ => {}
        }
        row.clear();
    }
    Ok(())
}

/// Visit sealed dependency records on the native connections identified by
/// the supplied admission anchors. Other connection payloads stay unloaded.
pub fn visit_connection_tails(
    root: &Path,
    anchors: BTreeSet<u64>,
    observe: impl FnMut(u64, &Value) -> Result<()>,
) -> Result<()> {
    visit_tails(root, anchors, recording::ReadPurpose::Evidence, observe)
}

pub fn visit_connection_tails_for_replay(
    root: &Path,
    anchors: BTreeSet<u64>,
    observe: impl FnMut(u64, &Value) -> Result<()>,
) -> Result<()> {
    visit_tails(root, anchors, recording::ReadPurpose::Replay, observe)
}

/// Recheck bounded driver setup on old recordings. Setup commands can be
/// stored off the mandatory timeline, so retain a prefix from each tape.
/// The protocol validates physical query sequence and completeness.
pub fn visit_connection_prefixes_for_replay(
    root: &Path,
    protocol: &str,
    limit: usize,
    mut observe: impl FnMut(&Value) -> Result<()>,
) -> Result<()> {
    let [timeline, observations] = sealed_session_paths(root, ReadPurpose::Replay)?;
    let mut lanes = BTreeMap::<Vec<u8>, usize>::new();
    for (is_setup, path) in [(true, observations), (false, timeline)] {
        if !is_setup && lanes.is_empty() {
            break;
        }
        let mut records = RecordStream::open_for_replay(&path)?;
        while let Some(row) = records.next_filtered_session_value(|cells| {
            let (kind, connection) = compact_connection(cells)?;
            if kind != protocol.as_bytes() || matches!(connection, b"-" | b"~") {
                return Ok(false);
            }
            let count = if is_setup {
                lanes.entry(connection.to_vec()).or_default()
            } else if let Some(count) = lanes.get_mut(connection) {
                count
            } else {
                return Ok(false);
            };
            if *count >= limit {
                return Ok(false);
            }
            *count += 1;
            Ok(true)
        })? {
            observe(&row)?;
        }
        lanes.values_mut().for_each(|count| *count = 0);
    }
    Ok(())
}

/// Visit the full native connection of each supplied admission so the protocol
/// can recheck both the start and the end of its transaction.
pub fn visit_connections_for_replay(
    root: &Path,
    anchors: &BTreeSet<u64>,
    mut observe: impl FnMut(&Value) -> Result<()>,
) -> Result<()> {
    if anchors.is_empty() {
        return Ok(());
    }
    let paths = sealed_session_paths(root, recording::ReadPurpose::Replay)?;
    let mut lanes = BTreeMap::<Vec<u8>, BTreeSet<Vec<u8>>>::new();
    for path in &paths {
        RecordStream::open_for_replay(path)?.next_filtered_session_value(|cells| {
            if anchors.contains(&compact_admission(cells)?) {
                let (protocol, connection) = compact_connection(cells)?;
                if !matches!(connection, b"-" | b"~") {
                    lanes
                        .entry(protocol.to_vec())
                        .or_default()
                        .insert(connection.to_vec());
                }
            }
            Ok(false)
        })?;
    }
    if lanes.is_empty() {
        return Ok(());
    }
    for path in paths {
        let mut records = RecordStream::open_for_replay(&path)?;
        while let Some(row) = records.next_filtered_session_value(|cells| {
            let (protocol, connection) = compact_connection(cells)?;
            Ok(lanes
                .get(protocol)
                .is_some_and(|connections| connections.contains(connection)))
        })? {
            observe(&row)?;
        }
    }
    Ok(())
}

fn visit_tails(
    root: &Path,
    mut anchors: BTreeSet<u64>,
    purpose: recording::ReadPurpose,
    mut observe: impl FnMut(u64, &Value) -> Result<()>,
) -> Result<()> {
    if anchors.is_empty() {
        return Ok(());
    }
    let mut lanes = BTreeMap::<Vec<u8>, BTreeMap<Vec<u8>, u64>>::new();
    for path in sealed_session_paths(root, purpose)? {
        let mut records = RecordStream::open_for_replay(&path)?;
        loop {
            let mut anchor = None;
            let row = records.next_filtered_session_value(|cells| {
                let seq = compact_admission(cells)?;
                let (protocol, connection) = compact_connection(cells)?;
                if anchors.remove(&seq) {
                    ensure!(
                        !matches!(connection, b"-" | b"~"),
                        "Session anchor {seq} has no native connection"
                    );
                    let prior = lanes
                        .entry(protocol.to_vec())
                        .or_default()
                        .insert(connection.to_vec(), seq);
                    ensure!(
                        prior.is_none(),
                        "multiple Session anchors on one native connection"
                    );
                }
                anchor = lanes
                    .get(protocol)
                    .and_then(|connections| connections.get(connection))
                    .copied()
                    .filter(|&start| start <= seq);
                Ok(anchor.is_some())
            })?;
            let Some(row) = row else { break };
            observe(anchor.expect("selected Session connection"), &row)?;
        }
    }
    ensure!(
        anchors.is_empty(),
        "Session schedule references missing connection anchors"
    );
    Ok(())
}

fn sealed_session_paths(root: &Path, purpose: recording::ReadPurpose) -> Result<[PathBuf; 2]> {
    let (root, manifest) = recording::manifest(root)?;
    ensure!(
        manifest.schema == SESSION_RECORDING_SCHEMA && manifest.readable_session(),
        "expected a sealed Source Session"
    );
    if purpose == recording::ReadPurpose::Evidence {
        recording::authenticate(&root)?;
    }
    Ok([root.join(session::FILE), observation_path(&root)])
}

fn compact_connection(cells: &[u8]) -> Result<(&[u8], &[u8])> {
    let mut columns = cells.split(|byte| *byte == b'\t').skip(1);
    let protocol = columns.next().context("missing dependency protocol")?;
    let connection = columns.nth(4).context("missing dependency connection")?;
    Ok((protocol, connection))
}

pub fn records(root: &Path) -> Result<impl Iterator<Item = Result<Value>> + use<>> {
    let (root, manifest) = recording::manifest(root)?;
    recording::authenticate(&root)?;
    let mut timeline = RecordStream::open(&recording::dependency_path(&root))?;
    let mut observations = (manifest.schema == SESSION_RECORDING_SCHEMA)
        .then(|| RecordStream::open(&observation_path(&root)))
        .transpose()?;
    let mut finished = false;
    Ok(std::iter::from_fn(move || {
        if finished {
            return None;
        }
        let result = (|| {
            if let Some((_, bytes)) = timeline.next()? {
                return Ok(Some(serde_json::from_slice(bytes)?));
            }
            if let Some(stream) = &mut observations
                && let Some((_, bytes)) = stream.next()?
            {
                return Ok(Some(serde_json::from_slice(bytes)?));
            }
            Ok(None)
        })();
        finished = !matches!(result, Ok(Some(_)));
        result.transpose()
    }))
}

/// Find a dependency or its lifecycle event by Source sequence.
pub fn dependency(root: &Path, sequence: u64) -> Result<Value> {
    dependency_with(root, sequence, ReadPurpose::Evidence)?
        .with_context(|| format!("no protected dependency record for Source sequence {sequence}"))
}

/// Inspect one dependency in the local recording without authenticating the ledger.
pub fn query_dependency(root: &Path, sequence: u64) -> Result<Value> {
    find_dependency(root, sequence)?
        .with_context(|| format!("no protected dependency record for Source sequence {sequence}"))
}

pub fn find_dependency(root: &Path, sequence: u64) -> Result<Option<Value>> {
    dependency_with(root, sequence, ReadPurpose::Replay)
}

fn dependency_with(root: &Path, sequence: u64, purpose: ReadPurpose) -> Result<Option<Value>> {
    let (root, manifest) = recording::manifest(root)?;
    ensure!(manifest.readable_session(), "Source lead-in is incomplete");
    if manifest.schema != SESSION_RECORDING_SCHEMA {
        return legacy_dependency(&root, sequence);
    }
    if purpose == ReadPurpose::Evidence {
        recording::authenticate(&root)?;
    }
    let admission = resolve_admission(&root, &manifest, sequence, purpose)?;
    let timeline = crate::session_integrity::events_with(&root, &manifest, purpose)?;
    let observation = crate::session_integrity::open_sized(
        &root,
        &manifest,
        partitions::FILES[partitions::OBSERVATIONS],
    )?;
    let files: [Box<dyn std::io::Read + Send>; 2] = [timeline, Box::new(observation)];
    let mut row = Vec::new();
    for input in files {
        let mut file = BufReader::new(input);
        while file.read_until(b'\n', &mut row)? > 0 {
            if let Some(cells) = record_cells(&row)?
                && compact_admission(cells)? == admission
            {
                return super::source::materialize_session_row(
                    &root,
                    manifest.run_epoch,
                    cells,
                    purpose,
                )
                .map(Some);
            }
            row.clear();
        }
    }
    Ok(None)
}

fn resolve_admission(
    root: &Path,
    manifest: &RecordingManifest,
    sequence: u64,
    purpose: ReadPurpose,
) -> Result<u64> {
    Ok(resolve_admissions(root, manifest, &[sequence].into(), purpose)?[&sequence])
}

fn resolve_admissions(
    root: &Path,
    manifest: &RecordingManifest,
    sequences: &BTreeSet<u64>,
    purpose: ReadPurpose,
) -> Result<BTreeMap<u64, u64>> {
    let mut result: BTreeMap<_, _> = sequences.iter().map(|&seq| (seq, seq)).collect();
    let mut wanted = sequences.iter().copied().peekable();
    let mut file = BufReader::new(crate::session_integrity::events_with(
        root, manifest, purpose,
    )?);
    let mut row = Vec::new();
    while wanted.peek().is_some() && file.read_until(b'\n', &mut row)? > 0 {
        let event = event_format::Row::parse(&row)?;
        let seq = event.sequence;
        while wanted.next_if(|&n| n < seq).is_some() {}
        if wanted.next_if_eq(&seq).is_some() {
            if is_record(event.kind) {
                result.insert(seq, compact_admission(event.payload())?);
            } else if session::primary_kind(event.kind).is_none()
                && let Some(event) = event.stream_event(manifest.run_epoch)?
            {
                result.insert(
                    seq,
                    event
                        .event
                        .dependency_sequence()
                        .context("Source event has no dependency")?,
                );
            }
        }
        row.clear();
    }
    Ok(result)
}

/// Resolve task evidence in two sequential passes, keeping only metadata.
/// Several lifecycle events may identify the same admitted dependency.
pub fn query_dependency_owners(
    root: &Path,
    sequences: &BTreeSet<u64>,
) -> Result<BTreeMap<u64, traffic_model::observation::RequestObservation>> {
    if sequences.is_empty() {
        return Ok(BTreeMap::new());
    }
    let (root, manifest) = recording::manifest(root)?;
    ensure!(manifest.readable_session(), "Source lead-in is incomplete");
    if manifest.schema != SESSION_RECORDING_SCHEMA {
        return sequences
            .iter()
            .map(|&n| {
                let mut row = query_dependency(&root, n)?;
                let owner = serde_json::from_value(row["observation"].take())
                    .context("task evidence needs dependency metadata")?;
                Ok((n, owner))
            })
            .collect();
    }
    let admissions = resolve_admissions(&root, &manifest, sequences, ReadPurpose::Replay)?;
    let metadata = admission_headers(&root, &manifest, admissions.values().copied().collect())?;
    admissions
        .into_iter()
        .map(|(sequence, admission)| {
            let meta = metadata
                .get(&admission)
                .with_context(|| {
                    format!("no protected dependency record for Source sequence {sequence}")
                })?
                .context("task evidence needs dependency metadata")?;
            Ok((sequence, meta))
        })
        .collect()
}

/// Case dispatch already knows the admission numbers. A missing row or
/// ownership declaration leaves the dependency open for attribution.
pub(crate) fn find_admission_owners(
    root: &Path,
    manifest: &RecordingManifest,
    mut admissions: BTreeSet<u64>,
) -> Result<BTreeMap<u64, Option<RequestObservation>>> {
    if admissions.is_empty() {
        return Ok(BTreeMap::new());
    }
    if manifest.schema == SESSION_RECORDING_SCHEMA {
        return admission_headers(root, manifest, admissions);
    }
    let mut result = BTreeMap::new();
    for record in records(root)? {
        let mut row = record?;
        if let Some(sequence) = row["capture"]["sequence"].as_u64()
            && admissions.remove(&sequence)
        {
            result.insert(sequence, serde_json::from_value(row["observation"].take())?);
            if admissions.is_empty() {
                break;
            }
        }
    }
    Ok(result)
}

fn admission_headers(
    root: &Path,
    manifest: &RecordingManifest,
    mut pending: BTreeSet<u64>,
) -> Result<BTreeMap<u64, Option<RequestObservation>>> {
    let terms = crate::dependency_columns::ReadTerms::open_for_replay(root)?;
    let mut result = BTreeMap::new();
    let mut row = Vec::new();
    for path in [session::FILE, partitions::FILES[partitions::OBSERVATIONS]] {
        let mut file = BufReader::with_capacity(
            64 * 1024,
            crate::session_integrity::open_sized(root, manifest, path)?,
        );
        while file.read_until(b'\n', &mut row)? > 0 {
            if let Some(cells) = record_cells(&row)? {
                let admission = compact_admission(cells)?;
                if pending.remove(&admission) {
                    let meta = crate::format::PendingDependency::observation(
                        cells,
                        manifest.run_epoch,
                        &terms,
                    )?;
                    result.insert(admission, meta);
                    if pending.is_empty() {
                        return Ok(result);
                    }
                }
            }
            row.clear();
        }
    }
    Ok(result)
}

fn legacy_dependency(root: &Path, sequence: u64) -> Result<Option<Value>> {
    for row in records(root)? {
        let row = row?;
        if row["capture"]["sequence"].as_u64() == Some(sequence) {
            return Ok(Some(row));
        }
    }
    Ok(None)
}

fn is_record(kind: &[u8]) -> bool {
    matches!(kind, b"dependency" | b"notification" | b"observation")
}

pub(crate) fn record_cells(row: &[u8]) -> Result<Option<&[u8]>> {
    let mut columns = row.splitn(4, |byte| *byte == b'\t');
    let kind = columns
        .nth(2)
        .context("missing recording stream row type")?;
    if is_record(kind) {
        return Ok(Some(columns.next().context("missing dependency cells")?));
    }
    Ok(None)
}

pub(crate) fn compact_admission(cells: &[u8]) -> Result<u64> {
    let sequence = cells
        .split(|byte| *byte == b'\t')
        .next()
        .unwrap_or_default();
    Ok(std::str::from_utf8(sequence)?.parse()?)
}

pub(crate) fn next_location(
    input: &mut impl BufRead,
    row: &mut Vec<u8>,
    offset: &mut u64,
    line: &mut usize,
    record_digest: bool,
) -> Result<Option<RecordLocation>> {
    loop {
        row.clear();
        let bytes = input.read_until(b'\n', row)?;
        if bytes == 0 {
            return Ok(None);
        }
        *line += 1;
        *offset += bytes as u64;
        if let Some(cells) = record_cells(row)? {
            let prefix = bytes - cells.len();
            let length = cells.len() as u64;
            let sha256 = if record_digest {
                digest(cells)
            } else {
                String::new()
            };
            row.copy_within(prefix.., 0);
            row.truncate(bytes - prefix);
            return Ok(Some(RecordLocation {
                line: *line,
                offset: *offset - length,
                length,
                sha256,
            }));
        }
    }
}
