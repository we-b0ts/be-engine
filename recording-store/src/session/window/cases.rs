//! Collect business events for selected primary requests across the sealed timeline.
use super::*;

pub fn primary_case_sequences(
    root: &Path,
    requests: &BTreeSet<u64>,
) -> Result<BTreeMap<u64, BTreeSet<u64>>> {
    if requests.is_empty() {
        return Ok(BTreeMap::new());
    }
    let (mut scanner, mut input) = open_scanner(root)?;
    let mut cases = BTreeMap::<u64, BTreeSet<u64>>::new();
    let mut admissions = BTreeMap::<u64, u64>::new();
    let mut starts = BTreeMap::<u64, (u64, u64)>::new();
    let mut row = Vec::new();
    while input.read_until(b'\n', &mut row)? != 0 {
        let (sequence, _, kind, fields) = parse_prefix(&row)?;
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
                kind if kind == SOURCE_TIMER_KIND.as_bytes() => {
                    let timer: SourceTimerEvent = serde_json::from_slice(fields)?;
                    if let RequestScope::Case { case_id } = timer.context.scope
                        && let Some(request) = IdentityKind::Case.sequence(scanner.epoch, case_id)
                        && let Some(sequences) = cases.get_mut(&request)
                    {
                        sequences.insert(sequence);
                    }
                }
                b"capture_started"
                    if scanner.target_admission_required(sequence)?
                        && !(fields.starts_with(b"runtime\t") && fields.ends_with(b"\t-"))
                        && let Some(OwnerLink::Request(request)) =
                            scanner.admission_owner(&row)?
                        && let Some(sequences) = cases.get_mut(&request) =>
                {
                    admissions.insert(sequence, request);
                    sequences.insert(sequence);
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
