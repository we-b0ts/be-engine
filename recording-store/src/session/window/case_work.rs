//! Find primary requests and owners for a Case-based coordinator handoff.

use super::*;
use crate::session::ownership::OwnershipOverrides;
use traffic_model::recording::RecordingManifest;

#[derive(Debug, Clone, Copy)]
pub enum CaseWorkOwner {
    Request(u64),
    Task(RequestScope, Uuid),
    Startup,
    Shutdown,
}

/// Admission and owner are independent. A dependency can have known wire
/// receipts even when neither the ledger nor a frozen correction names an owner.
#[derive(Debug, Clone, Copy)]
pub struct CaseWorkItem {
    pub admission: Option<u64>,
    pub owner: Option<CaseWorkOwner>,
}

impl CaseWorkItem {
    fn direct(owner: CaseWorkOwner) -> Self {
        Self {
            admission: None,
            owner: Some(owner),
        }
    }

    fn request(&self) -> Option<u64> {
        match self.owner {
            Some(CaseWorkOwner::Request(seq)) => Some(seq),
            _ => None,
        }
    }
}

#[derive(Default)]
pub struct SourceCaseWork {
    pub recording_epoch: Uuid,
    pub through_sequence: u64,
    pub requests: BTreeMap<u64, PrimaryRoute>,
    pub items: BTreeMap<u64, CaseWorkItem>,
}

/// Resolve the effective owner before selecting routes. Unlinked admissions
/// use a single batched header lookup without opening either payload.
pub fn source_case_work(
    root: &Path,
    frontier: u64,
    interested: &BTreeSet<u64>,
    corrections: Option<&OwnershipOverrides>,
) -> Result<SourceCaseWork> {
    let (root, manifest) = recording::manifest(root)?;
    if let Some(plan) = corrections {
        ensure!(
            manifest.run_id == plan.recording_id && manifest.run_epoch == plan.recording_epoch,
            "Case ownership corrections belong to another recording"
        );
    }
    let (mut scanner, mut input) = open_scanner_with(&root, &manifest)?;
    let mut work = SourceCaseWork {
        recording_epoch: manifest.run_epoch,
        ..Default::default()
    };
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
                work.items.remove(&start);
            }
        }
        if past_window {
            if kind == b"primary_request" {
                scanner.observe(event)?;
            }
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
            && let Some(item) = scanner.case_work_item(seq, kind, fields)?
        {
            if let Some(sequence) = item.admission {
                focused_dependencies.insert(sequence);
                if kind == b"wire_output_started" && scanner.legacy_starts.is_some() {
                    legacy_starts.insert(seq, sequence);
                }
                work.items.entry(sequence).or_insert(item);
            }
            work.items.insert(seq, item);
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
    work.resolve_owners(&root, &manifest, corrections)?;
    let resolved = work
        .items
        .values()
        .filter_map(CaseWorkItem::request)
        .collect::<BTreeSet<_>>();
    // A correction can reference a later primary request. Continue at the
    // first unread row without extending the window of completed actions.
    if let Some(&last) = resolved.last().filter(|&&seq| seq > work.through_sequence) {
        while !row.is_empty() {
            let event = event_format::Row::parse(&row)?;
            if event.kind == b"primary_request" && resolved.contains(&event.sequence) {
                scanner.observe(event)?;
            }
            if event.sequence >= last {
                break;
            }
            row.clear();
            input.read_until(b'\n', &mut row)?;
        }
    }
    let mut probes = BTreeSet::new();
    for request in resolved {
        match scanner.request_owner(request)? {
            Some(WindowFailureOwner::Request(route)) => {
                work.requests.insert(request, route);
            }
            Some(WindowFailureOwner::Startup) => {
                probes.insert(request);
            }
            _ => anyhow::bail!("find corrected primary Source request {request}"),
        }
    }
    // Readiness probes have Case IDs on the wire but no API assignment.
    // Preserve the admission number for dependent wire evidence.
    if !probes.is_empty() {
        for item in work.items.values_mut() {
            if item.request().is_some_and(|seq| probes.contains(&seq)) {
                item.owner = Some(CaseWorkOwner::Startup);
            }
        }
    }
    Ok(work)
}

impl SourceCaseWork {
    fn resolve_owners(
        &mut self,
        root: &Path,
        manifest: &RecordingManifest,
        corrections: Option<&OwnershipOverrides>,
    ) -> Result<()> {
        let corrected = |seq: &u64| corrections.and_then(|plan| plan.dependencies.get(seq));
        let missing = self
            .items
            .iter()
            .filter_map(|(&sequence, item)| {
                (item.admission == Some(sequence)
                    && item.owner.is_none()
                    && corrected(&sequence).is_none())
                .then_some(sequence)
            })
            .collect();
        let headers = crate::session_records::find_admission_owners(root, manifest, missing)?;
        for item in self.items.values_mut() {
            if let Some(admission) = item.admission {
                if let Some(case) = corrected(&admission) {
                    item.owner = Some(CaseWorkOwner::Request(case.case_request_seq));
                } else if item.owner.is_none()
                    && let Some(Some(meta)) = headers.get(&admission)
                {
                    let request = match meta.scope {
                        RequestScope::Case { case_id } => {
                            IdentityKind::Case.sequence(manifest.run_epoch, case_id)
                        }
                        RequestScope::Process => None,
                    };
                    item.owner = Some(
                        request
                            .map(CaseWorkOwner::Request)
                            .unwrap_or(CaseWorkOwner::Task(meta.scope, meta.task_id)),
                    );
                }
            }
            if let Some(CaseWorkOwner::Task(RequestScope::Process, task)) = item.owner
                && let Some(case) = corrections.and_then(|plan| plan.task_ownership.get(&task))
            {
                item.owner = Some(CaseWorkOwner::Request(case.case_request_seq));
            }
        }
        Ok(())
    }
}

impl WindowScanner {
    fn case_work_item(&self, seq: u64, kind: &[u8], fields: &[u8]) -> Result<Option<CaseWorkItem>> {
        use PrimaryEventKind::*;
        let owner = |context: traffic_model::observation::RequestObservation| match context.scope {
            RequestScope::Case { case_id } => IdentityKind::Case
                .sequence(self.epoch, case_id)
                .map(CaseWorkOwner::Request),
            RequestScope::Process if self.source_stopped => Some(CaseWorkOwner::Shutdown),
            RequestScope::Process => Some(CaseWorkOwner::Task(context.scope, context.task_id)),
        };
        let direct = |owner| Ok(Some(CaseWorkItem::direct(owner)));
        let dependency = match primary_kind(kind) {
            Some(SourceStart | Ready) => return direct(CaseWorkOwner::Startup),
            Some(Stop | SourceExit) => return direct(CaseWorkOwner::Shutdown),
            Some(PrimaryRequest) => return direct(CaseWorkOwner::Request(seq)),
            Some(
                PrimaryResponseHeaders
                | PrimaryResponsePart
                | PrimaryResponseTrailers
                | PrimaryResponseEnd
                | PrimaryCancel,
            ) => {
                return direct(CaseWorkOwner::Request(linked_request_sequence(
                    first_field(fields),
                    seq,
                )?));
            }
            None if kind == b"capture_started" => seq,
            None if matches!(
                kind,
                b"wire_output_started" | b"wire_output" | b"capture_terminated"
            ) =>
            {
                parse(first_field(fields), "dependency sequence")?
            }
            Some(Scheduler) => {
                return Ok(
                    owner(serde_json::from_slice(first_field(fields))?).map(CaseWorkItem::direct)
                );
            }
            None if kind == SOURCE_TIMER_KIND.as_bytes() => {
                return Ok(
                    owner(serde_json::from_slice::<SourceTimerEvent>(fields)?.context)
                        .map(CaseWorkItem::direct),
                );
            }
            None => return Ok(None),
        };
        let owner = self
            .active_admissions
            .get(&dependency)
            .copied()
            .flatten()
            .map(|link| match link {
                OwnerLink::Request(seq) => CaseWorkOwner::Request(seq),
                OwnerLink::Startup => CaseWorkOwner::Startup,
                OwnerLink::Shutdown => CaseWorkOwner::Shutdown,
            });
        Ok(Some(CaseWorkItem {
            admission: Some(dependency),
            owner,
        }))
    }
}
