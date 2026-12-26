//! Project generated input evidence in one timeline pass across providers.
//! A Source selector only sees requests explicitly admitted to its Case.
//! A frozen correction selects an exact, previously authorized evidence event.
use super::{PrimaryEventKind, ReadPurpose, SegmentWindow, recording};
use crate::{
    dependency_columns::ReadTerms,
    event_format::Row,
    format::PendingDependency,
    partitions, session_integrity,
    session_records::{compact_admission, compact_connection, is_record, resolve_admissions},
};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    io::{BufRead, BufReader},
    path::Path,
};
use traffic_model::{recording::SESSION_RECORDING_SCHEMA, trace::CaptureEvent};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Request {
    Admitted(Uuid),
    Evidence(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Response {
    Complete(Uuid),
    Part(u64),
}

#[derive(Default)]
pub struct Selection {
    pub admitted: HashMap<Uuid, HashSet<&'static str>>,
    pub evidence: BTreeSet<u64>,
    pub responses: HashSet<Uuid>,
    pub parts: HashSet<u64>,
}

impl Selection {
    pub fn visit(
        self,
        root: &Path,
        body_limit: usize,
        mut request: impl FnMut(Request, &str, &Value) -> Result<()>,
        mut response: impl FnMut(Response, Uuid, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let Self {
            admitted,
            evidence,
            responses,
            parts,
        } = self;
        let has_requests = !admitted.is_empty() || !evidence.is_empty();
        if !has_requests && responses.is_empty() && parts.is_empty() {
            return Ok(());
        }
        let (root, manifest) = recording::manifest(root)?;
        ensure!(
            manifest.schema == SESSION_RECORDING_SCHEMA && manifest.readable_session(),
            "expected a sealed Source Session"
        );
        let epoch = manifest.run_epoch;
        let purpose = ReadPurpose::Replay;
        let terms = has_requests
            .then(|| ReadTerms::open_for_replay(&root))
            .transpose()?;
        let mut exact = HashMap::<u64, Vec<u64>>::new();
        if !evidence.is_empty() {
            for (seq, admission) in resolve_admissions(&root, &manifest, &evidence, purpose)? {
                exact.entry(admission).or_default().push(seq);
            }
        }
        let mut segments =
            SegmentWindow::new_copying(root.clone()).with_manifest(&manifest, purpose);
        let mut selected = HashMap::new();
        let mut bodies = Bodies::new(responses, parts, body_limit);
        let mut row = Vec::new();
        for path in [super::FILE, partitions::FILES[partitions::OBSERVATIONS]] {
            let timeline = path == super::FILE;
            if !timeline && exact.is_empty() {
                break;
            }
            let mut input = BufReader::with_capacity(
                64 * 1024,
                session_integrity::open_sized(&root, &manifest, path)?,
            );
            while input.read_until(b'\n', &mut row)? != 0 {
                let event = Row::parse(&row)?;
                match event.kind {
                    b"capture_started" if timeline && !admitted.is_empty() => {
                        if let Some(start) = event.stream_event(epoch)?
                            && let CaptureEvent::Started {
                                admitted_case: Some(case),
                                ..
                            } = start.event
                            && admitted.contains_key(&case)
                        {
                            selected.insert(event.sequence, case);
                        }
                    }
                    kind if is_record(kind) && (!selected.is_empty() || !exact.is_empty()) => {
                        let cells = event.payload();
                        let admission = compact_admission(cells)?;
                        let sequences = exact.remove(&admission);
                        let case = (timeline && kind == b"dependency")
                            .then(|| selected.remove(&admission))
                            .flatten();
                        if case.is_some() || sequences.is_some() {
                            let protocol = std::str::from_utf8(compact_connection(cells)?.0)?;
                            let owner = case.filter(|id| admitted[id].contains(protocol));
                            if owner.is_some() || sequences.is_some() {
                                let doc = PendingDependency::materialize_with_response(
                                    cells,
                                    epoch,
                                    terms.as_ref().context("missing request terms")?,
                                    |reference| Ok(segments.read(reference)?.to_vec()),
                                    |_| false,
                                )?;
                                if let Some(case) = owner {
                                    request(Request::Admitted(case), protocol, &doc)?;
                                }
                                for seq in sequences.into_iter().flatten() {
                                    request(Request::Evidence(seq), protocol, &doc)?;
                                }
                            }
                        }
                    }
                    b"primary_response_part" | b"primary_response_end" | b"primary_cancel"
                        if timeline =>
                    {
                        bodies.observe(event, epoch, &mut segments, &mut response)?;
                    }
                    b"stop" if timeline => {
                        ensure!(
                            bodies.pending.is_empty(),
                            "referenced response incomplete at Stop"
                        );
                    }
                    _ => {}
                }
                row.clear();
            }
        }
        ensure!(exact.is_empty(), "missing generated request evidence");
        ensure!(
            bodies.pending.is_empty() && bodies.parts.is_empty(),
            "missing generated response evidence"
        );
        Ok(())
    }
}

/// Keep only selected open responses. A parseable JSON prefix never counts as
/// a complete response. A part correction names a specific frame independently.
struct Bodies {
    pending: HashSet<Uuid>,
    parts: HashSet<u64>,
    buffers: HashMap<Uuid, Vec<u8>>,
    limit: usize,
}

impl Bodies {
    fn new(pending: HashSet<Uuid>, parts: HashSet<u64>, limit: usize) -> Self {
        Self {
            pending,
            parts,
            buffers: HashMap::new(),
            limit,
        }
    }
    fn observe(
        &mut self,
        event: Row<'_>,
        epoch: Uuid,
        segments: &mut SegmentWindow,
        visit: &mut impl FnMut(Response, Uuid, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let seq = event.sequence;
        if self.pending.is_empty() && !self.parts.contains(&seq) {
            return Ok(());
        }
        let case = super::linked_exchange(&mut event.payload().split(|&b| b == b'\t'), epoch, seq)?;
        let whole = self.pending.contains(&case);
        match event.kind {
            b"primary_response_part" if whole || self.parts.contains(&seq) => {
                let super::ReplayEvent::ResponsePart { data, .. } = super::decode(
                    PrimaryEventKind::PrimaryResponsePart,
                    seq,
                    event.payload(),
                    epoch,
                    segments,
                )?
                else {
                    anyhow::bail!("invalid primary response part at {seq}")
                };
                if self.parts.remove(&seq) {
                    ensure!(
                        data.len() <= self.limit,
                        "generated response part too large at {seq}"
                    );
                    visit(Response::Part(seq), case, &data)?;
                }
                if whole {
                    let body = self.buffers.entry(case).or_default();
                    ensure!(
                        data.len() <= self.limit - body.len(),
                        "generated response too large at {seq}"
                    );
                    body.extend_from_slice(&data);
                }
            }
            b"primary_response_end" if self.pending.remove(&case) => {
                let body = self
                    .buffers
                    .remove(&case)
                    .context("missing referenced response body")?;
                visit(Response::Complete(case), case, &body)?;
            }
            b"primary_cancel" if whole => anyhow::bail!("referenced response cancelled at {seq}"),
            _ => {}
        }
        Ok(())
    }
}
