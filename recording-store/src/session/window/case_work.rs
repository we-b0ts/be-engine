//! Find primary requests and owners for a Case-based coordinator handoff.

use super::*;

#[derive(Debug, Clone)]
pub enum CaseWorkOwner {
    Request(u64),
    Dependency {
        sequence: u64,
        owner: Option<Box<CaseWorkOwner>>,
    },
    ProcessTask(Uuid),
    Startup,
    Shutdown,
}

#[derive(Default)]
pub struct SourceCaseWork {
    pub through_sequence: u64,
    pub requests: BTreeMap<u64, PrimaryRoute>,
    pub owners: BTreeMap<u64, CaseWorkOwner>,
}

/// Scan one sealed timeline to select primary requests and resolve the named
/// evidence events. Dependency bodies are only needed for an unowned event
/// selected for further diagnosis.
pub fn source_case_work(
    root: &Path,
    frontier: u64,
    interested: &BTreeSet<u64>,
) -> Result<SourceCaseWork> {
    let (mut scanner, mut input) = open_scanner(root)?;
    let mut work = SourceCaseWork::default();
    let mut row = Vec::new();
    let mut found_frontier = false;
    let last_evidence = interested.last().copied().unwrap_or(frontier).max(frontier);
    let mut focused_dependencies = BTreeSet::new();
    let mut legacy_starts = BTreeMap::new();
    while input.read_until(b'\n', &mut row)? > 0 {
        let event = event_format::Row::parse(&row)?;
        let seq = event.sequence;
        let kind = event.kind;
        let fields = event.payload();
        let past_window = seq > last_evidence && focused_dependencies.is_empty();
        if past_window && legacy_starts.is_empty() {
            break;
        }
        // Current seals index cancellations, including those published long
        // after the terminal receipt. Older ledgers need to inspect the tail.
        if kind == b"wire_output_cancelled" && !legacy_starts.is_empty() {
            let (dependency, start) = output_cancellation(fields)?;
            if legacy_starts.get(&start) == Some(&dependency) {
                legacy_starts.remove(&start);
                work.owners.remove(&start);
            }
        }
        if past_window {
            row.clear();
            continue;
        }
        found_frontier |= seq == frontier;
        scanner.observe(event)?;
        if found_frontier {
            work.through_sequence = seq;
        }
        // Stop ends pending business deliveries. Post-stop receipts belong
        // to cleanup and must not extend the implementer's assignment.
        if scanner.source_stopped {
            focused_dependencies.clear();
        }
        let lifecycle = if matches!(
            kind,
            b"wire_output_started" | b"wire_output" | b"capture_terminated"
        ) {
            Some(dependency_output(fields)?)
        } else {
            None
        };
        if (interested.contains(&seq)
            || lifecycle.is_some_and(|(dependency, _)| focused_dependencies.contains(&dependency)))
            && !scanner.cancelled_starts.contains(&seq)
            && let Some(owner) = scanner.case_work_owner(seq, kind, fields)?
        {
            if let CaseWorkOwner::Dependency { sequence, .. } = owner {
                focused_dependencies.insert(sequence);
                if kind == b"wire_output_started" && scanner.legacy_starts.is_some() {
                    legacy_starts.insert(seq, sequence);
                }
                work.owners.entry(sequence).or_insert_with(|| owner.clone());
            }
            work.owners.insert(seq, owner);
        }
        if let Some((dependency, output)) = lifecycle
            && closes_admission(kind, output)
        {
            focused_dependencies.remove(&dependency);
            scanner.active_admissions.remove(&dependency);
        }
        row.clear();
    }
    ensure!(
        found_frontier,
        "Source session does not contain sequence {frontier}"
    );
    let resolved = work
        .owners
        .values()
        .filter_map(CaseWorkOwner::request)
        .collect::<BTreeSet<_>>();
    let mut probes = BTreeSet::new();
    for request in resolved {
        match scanner.request_owner(request)? {
            Some(WindowFailureOwner::Request(route)) => {
                work.requests.insert(request, route);
            }
            Some(WindowFailureOwner::Startup) => {
                probes.insert(request);
            }
            _ => {}
        }
    }
    // Readiness probes have Case IDs on the wire but no API assignment.
    // Preserve the admission number for dependent wire evidence.
    if !probes.is_empty() {
        for owner in work.owners.values_mut() {
            if owner.request().is_some_and(|seq| probes.contains(&seq)) {
                match owner {
                    CaseWorkOwner::Dependency { owner, .. } => {
                        *owner = Some(Box::new(CaseWorkOwner::Startup));
                    }
                    _ => *owner = CaseWorkOwner::Startup,
                }
            }
        }
    }
    Ok(work)
}

impl CaseWorkOwner {
    pub fn request(&self) -> Option<u64> {
        match self {
            Self::Request(seq) => Some(*seq),
            Self::Dependency { owner, .. } => owner.as_deref().and_then(Self::request),
            Self::ProcessTask(_) | Self::Startup | Self::Shutdown => None,
        }
    }
}

impl WindowScanner {
    fn case_work_owner(
        &self,
        seq: u64,
        kind: &[u8],
        fields: &[u8],
    ) -> Result<Option<CaseWorkOwner>> {
        use PrimaryEventKind::*;
        let owner = |context: traffic_model::observation::RequestObservation| match context.scope {
            RequestScope::Case { case_id } => IdentityKind::Case
                .sequence(self.epoch, case_id)
                .map(CaseWorkOwner::Request),
            RequestScope::Process if self.source_stopped => Some(CaseWorkOwner::Shutdown),
            RequestScope::Process => Some(CaseWorkOwner::ProcessTask(context.task_id)),
        };
        let dependency = match primary_kind(kind) {
            Some(SourceStart | Ready) => return Ok(Some(CaseWorkOwner::Startup)),
            Some(Stop | SourceExit) => return Ok(Some(CaseWorkOwner::Shutdown)),
            Some(PrimaryRequest) => return Ok(Some(CaseWorkOwner::Request(seq))),
            Some(
                PrimaryResponseHeaders
                | PrimaryResponsePart
                | PrimaryResponseTrailers
                | PrimaryResponseEnd
                | PrimaryCancel,
            ) => {
                return Ok(Some(CaseWorkOwner::Request(linked_request_sequence(
                    first_field(fields),
                    seq,
                )?)));
            }
            None if kind == b"capture_started" => seq,
            None if matches!(
                kind,
                b"wire_output_started" | b"wire_output" | b"capture_terminated"
            ) =>
            {
                parse(first_field(fields), "dependency sequence")?
            }
            Some(Scheduler) => return Ok(owner(serde_json::from_slice(first_field(fields))?)),
            None if kind == SOURCE_TIMER_KIND.as_bytes() => {
                return Ok(owner(
                    serde_json::from_slice::<SourceTimerEvent>(fields)?.context,
                ));
            }
            None => return Ok(None),
        };
        let owner = self
            .active_admissions
            .get(&dependency)
            .copied()
            .flatten()
            .map(|link| {
                Box::new(match link {
                    OwnerLink::Request(seq) => CaseWorkOwner::Request(seq),
                    OwnerLink::Startup => CaseWorkOwner::Startup,
                    OwnerLink::Shutdown => CaseWorkOwner::Shutdown,
                })
            });
        Ok(Some(CaseWorkOwner::Dependency {
            sequence: dependency,
            owner,
        }))
    }
}
