//! Collect business events for selected primary requests across the sealed timeline.
use super::*;

pub fn primary_case_sequences(
    root: &Path,
    requests: &BTreeSet<u64>,
) -> Result<BTreeMap<u64, BTreeSet<u64>>> {
    assigned_case_sequences(root, requests, &BTreeMap::new(), &BTreeMap::new())
}

/// Include process work explicitly assigned to a request by the recording plan.
pub fn assigned_case_sequences(
    root: &Path,
    requests: &BTreeSet<u64>,
    dependencies: &BTreeMap<u64, u64>,
    tasks: &BTreeMap<Uuid, u64>,
) -> Result<BTreeMap<u64, BTreeSet<u64>>> {
    if requests.is_empty() {
        return Ok(BTreeMap::new());
    }
    let (mut scanner, mut input) = open_scanner(root)?;
    let task_admissions = if tasks.values().any(|seq| requests.contains(seq)) {
        task_admissions(root, scanner.epoch, tasks, requests)?
    } else {
        BTreeMap::new()
    };
    let mut cases = BTreeMap::<u64, BTreeSet<u64>>::new();
    let mut admissions = BTreeMap::<u64, u64>::new();
    let mut starts = BTreeMap::<u64, (u64, u64)>::new();
    let mut row = Vec::new();
    while input.read_until(b'\n', &mut row)? != 0 {
        let event = event_format::Row::parse(&row)?;
        let sequence = event.sequence;
        let kind = event.kind;
        let fields = event.payload();
        match primary_kind(kind) {
            Some(PrimaryEventKind::Stop) => break,
            Some(PrimaryEventKind::PrimaryRequest) if requests.contains(&sequence) => {
                cases.insert(sequence, [sequence].into());
            }
            Some(
                PrimaryEventKind::PrimaryResponseHeaders
                | PrimaryEventKind::PrimaryResponsePart
                | PrimaryEventKind::PrimaryResponseTrailers
                | PrimaryEventKind::PrimaryResponseEnd
                | PrimaryEventKind::PrimaryCancel,
            ) => {
                let request = linked_request_sequence(first_field(fields), sequence)?;
                if let Some(sequences) = cases.get_mut(&request) {
                    sequences.insert(sequence);
                }
            }
            _ => match kind {
                kind if kind == b"scheduler" || kind == SOURCE_TIMER_KIND.as_bytes() => {
                    let context = if kind == b"scheduler" {
                        serde_json::from_slice(first_field(fields))?
                    } else {
                        serde_json::from_slice::<SourceTimerEvent>(fields)?.context
                    };
                    let request = match context.scope {
                        RequestScope::Case { case_id } => {
                            IdentityKind::Case.sequence(scanner.epoch, case_id)
                        }
                        RequestScope::Process => tasks.get(&context.task_id).copied(),
                    };
                    if let Some(request) = request
                        && let Some(sequences) = cases.get_mut(&request)
                    {
                        sequences.insert(sequence);
                    }
                }
                b"capture_started" if scanner.target_admission_required(sequence)? => {
                    let owner = match dependencies
                        .get(&sequence)
                        .or_else(|| task_admissions.get(&sequence))
                    {
                        Some(&request) => Some(OwnerLink::Request(request)),
                        None if fields.starts_with(b"runtime\t") && fields.ends_with(b"\t-") => {
                            None
                        }
                        None => scanner.admission_owner(event)?,
                    };
                    if let Some(OwnerLink::Request(request)) = owner
                        && let Some(sequences) = cases.get_mut(&request)
                    {
                        admissions.insert(sequence, request);
                        sequences.insert(sequence);
                    }
                }
                b"wire_output_cancelled" => {
                    let (admission, start) = output_cancellation(fields)?;
                    if let Some((open, request)) = starts.remove(&start)
                        && open == admission
                    {
                        cases
                            .get_mut(&request)
                            .expect("selected Case")
                            .remove(&start);
                    }
                }
                b"wire_output_started" | b"wire_output" | b"capture_terminated" => {
                    let (admission, output) = dependency_output(fields)?;
                    if let Some(&request) = admissions.get(&admission) {
                        if !scanner.cancelled_starts.contains(&sequence) {
                            cases
                                .get_mut(&request)
                                .expect("selected Case")
                                .insert(sequence);
                            if kind == b"wire_output_started" && scanner.legacy_starts.is_some() {
                                starts.insert(sequence, (admission, request));
                            }
                        }
                        if closes_admission(kind, output) {
                            admissions.remove(&admission);
                        }
                    }
                }
                _ => {}
            },
        }
        row.clear();
    }
    // Stop is the terminal boundary for any request still open at shutdown.
    ensure!(
        cases.len() == requests.len(),
        "selected API Case is missing from the sealed Source timeline"
    );
    Ok(cases)
}

// Task IDs live in completed dependency headers, after admission and output.
// Only corrections for whole tasks need this pass. Never load response bodies.
fn task_admissions(
    root: &Path,
    epoch: Uuid,
    tasks: &BTreeMap<Uuid, u64>,
    requests: &BTreeSet<u64>,
) -> Result<BTreeMap<u64, u64>> {
    use crate::{
        dependency_columns::ReadTerms, format::PendingDependency, session_records,
        source::RecordStream,
    };
    use traffic_model::observation::RequestObservation;
    let mut admissions = BTreeMap::new();
    let terms = ReadTerms::open_for_replay(root)?;
    for path in [
        root.join(crate::session::FILE),
        session_records::observation_path(root),
    ] {
        RecordStream::open_for_replay(&path)?.next_filtered_session_value(|cells| {
            let (mut header, _) = PendingDependency::materialize_header(cells, epoch, &terms)?;
            if let Some(meta) = header.get_mut("observation").filter(|m| !m.is_null()) {
                let meta: RequestObservation = serde_json::from_value(meta.take())?;
                if meta.scope == RequestScope::Process
                    && let Some(&case) = tasks.get(&meta.task_id)
                    && requests.contains(&case)
                {
                    admissions.insert(session_records::compact_admission(cells)?, case);
                }
            }
            Ok(false)
        })?;
    }
    Ok(admissions)
}
