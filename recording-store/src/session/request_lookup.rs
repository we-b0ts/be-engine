//! Bounded lookup of primary request locations without reading response payloads.

use std::{
    collections::{BTreeMap, HashSet},
    io::{BufRead, BufReader},
    ops::RangeInclusive,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use traffic_model::recording::identity::IdentityKind;
use uuid::Uuid;

use super::{PrimaryEventKind, decode_document, parse_prefix, primary_kind};
use crate::{
    session_integrity,
    source::{recording, segment_window::SegmentWindow},
};

pub struct PrimaryRequestLocation {
    pub sequence: u64,
    pub offset_micros: u64,
    pub exchange: Uuid,
    pub route: PrimaryRoute,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimaryRoute {
    pub method: String,
    pub path: String,
}

/// Read each request-scoped timer's lower bound without opening HTTP bodies.
/// Requests still open at Source Stop are bounded by Stop itself.
pub fn primary_completion_offsets(root: &Path) -> Result<BTreeMap<u64, u64>> {
    let (root, manifest) = recording::manifest(root)?;
    ensure!(
        manifest.readable_session(),
        "Source session capture is incomplete"
    );
    read_completion_offsets(BufReader::with_capacity(
        64 * 1024,
        session_integrity::events_with(&root, &manifest, recording::ReadPurpose::Replay)?,
    ))
}

fn read_completion_offsets(mut input: impl BufRead) -> Result<BTreeMap<u64, u64>> {
    let mut completions = BTreeMap::new();
    let mut open = HashSet::new();
    let mut row = Vec::new();
    while input.read_until(b'\n', &mut row)? != 0 {
        let (sequence, offset, kind, fields) = parse_prefix(&row)?;
        match primary_kind(kind) {
            Some(PrimaryEventKind::PrimaryRequest) => {
                open.insert(sequence);
            }
            Some(PrimaryEventKind::Stop) => {
                completions.extend(open.into_iter().map(|request| (request, offset)));
                break;
            }
            Some(PrimaryEventKind::PrimaryCancel | PrimaryEventKind::PrimaryResponseEnd) => {
                let request = super::linked_request_sequence(
                    fields.split(|&b| b == b'\t').next().unwrap_or_default(),
                    sequence,
                )?;
                ensure!(
                    open.remove(&request),
                    "completion at {sequence} has no open primary request {request}"
                );
                completions.insert(request, offset);
            }
            _ => {}
        }
        row.clear();
    }
    Ok(completions)
}

/// Return the first non-probe request whose route satisfies the selection.
pub fn first_primary_request(
    root: &Path,
    sequences: RangeInclusive<u64>,
    matches: impl Fn(&PrimaryRoute) -> bool,
) -> Result<Option<PrimaryRequestLocation>> {
    let (root, manifest) = recording::manifest(root)?;
    ensure!(
        manifest.readable_session(),
        "Source session capture is incomplete"
    );
    let mut input = BufReader::with_capacity(
        64 * 1024,
        session_integrity::events_with(&root, &manifest, recording::ReadPurpose::Replay)?,
    );
    let mut segments =
        SegmentWindow::new_copying(root).with_manifest(&manifest, recording::ReadPurpose::Replay);
    let mut row = Vec::new();
    let mut previous = (0, 0);
    let mut saw_source_start = false;
    while input.read_until(b'\n', &mut row)? != 0 {
        let (sequence, offset_micros, kind, fields) = parse_prefix(&row)?;
        ensure!(
            sequence > previous.0 && offset_micros >= previous.1,
            "unordered session event {sequence}"
        );
        previous = (sequence, offset_micros);
        if let Some(kind) = primary_kind(kind) {
            ensure!(
                saw_source_start || kind == PrimaryEventKind::SourceStart,
                "Source session does not start with a process launch"
            );
            saw_source_start = true;
            if kind == PrimaryEventKind::PrimaryRequest
                && sequences.contains(&sequence)
                && let Some(route) = read_primary_route(fields, &mut segments)?
                && matches(&route)
            {
                return Ok(Some(PrimaryRequestLocation {
                    sequence,
                    offset_micros,
                    exchange: IdentityKind::Case.bridge(manifest.run_epoch, sequence),
                    route,
                }));
            }
        }
        if sequence >= *sequences.end() {
            break;
        }
        row.clear();
    }
    ensure!(
        saw_source_start,
        "Source session does not start with a process launch"
    );
    Ok(None)
}

pub(super) fn read_primary_route(
    document: &[u8],
    segments: &mut SegmentWindow,
) -> Result<Option<PrimaryRoute>> {
    #[derive(Deserialize)]
    struct RequestFields {
        method: String,
        uri: String,
        #[serde(default, rename = "_session_probe")]
        probe: bool,
    }
    let request: RequestFields = decode_document(document, segments)?;
    if request.probe {
        return Ok(None);
    }
    let uri: http::Uri = request.uri.parse().context("invalid primary URI")?;
    Ok(Some(PrimaryRoute {
        method: request.method,
        path: uri.path().to_owned(),
    }))
}

/// Read only the selected Case bodies for recorded generated-input references.
pub fn referenced_responses(root: &Path, cases: &HashSet<Uuid>) -> Result<BTreeMap<Uuid, Vec<u8>>> {
    let mut bodies = BTreeMap::<Uuid, Vec<u8>>::new();
    if cases.is_empty() {
        return Ok(bodies);
    }
    let (root, manifest) = recording::manifest(root)?;
    ensure!(manifest.readable_session(), "incomplete response recording");
    let mut input = BufReader::with_capacity(
        65536,
        session_integrity::events_with(&root, &manifest, recording::ReadPurpose::Replay)?,
    );
    let mut segments =
        SegmentWindow::new_copying(root).with_manifest(&manifest, recording::ReadPurpose::Replay);
    let mut row = Vec::new();
    while input.read_until(b'\n', &mut row)? != 0 {
        let (seq, _, kind, fields) = parse_prefix(&row)?;
        if kind == b"primary_response_part" {
            let mut cells = fields.split(|&b| b == b'\t');
            let id = super::linked_exchange(&mut cells, manifest.run_epoch, seq)?;
            if cases.contains(&id) {
                let reference = cells.nth(1).context("missing response data")?;
                if reference != b"-" {
                    let data = segments.read(&super::parse_reference(reference)?)?;
                    bodies.entry(id).or_default().extend_from_slice(&data);
                }
            }
        }
        row.clear();
    }
    Ok(bodies)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_open_requests_receive_the_stop_offset() -> Result<()> {
        let rows = "1\t0\tsource_start\n\
                    2\t1\tprimary_request\n\
                    3\t1\tprimary_request\n\
                    4\t2\tprimary_response_end\t2\n\
                    5\t3\tprimary_request\n\
                    6\t4\tprimary_cancel\t5\n\
                    7\t5\tprimary_request\n";
        assert_eq!(
            read_completion_offsets(rows.as_bytes())?,
            [(2, 2), (5, 4)].into()
        );
        let stopped =
            format!("{rows}8\t9\tstop\n9\t10\tprimary_response_end\t3\n10\t11\tprimary_request\n");
        assert_eq!(
            read_completion_offsets(stopped.as_bytes())?,
            [(2, 2), (3, 9), (5, 4), (7, 9)].into()
        );
        Ok(())
    }
}
