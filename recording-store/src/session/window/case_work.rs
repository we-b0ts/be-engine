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
    pub window_end_micros: u64,
    pub requests: BTreeMap<u64, PrimaryRoute>,
    pub owners: BTreeMap<u64, CaseWorkOwner>,
}

/// Scan one sealed timeline to select primary requests and resolve the named
/// evidence events. Dependency bodies are only needed for an unowned event
/// selected for further diagnosis.
pub fn source_case_work(
    root: &Path,
    frontier: u64,
    window_micros: u64,
    previous_window_end_micros: Option<u64>,
    interested: &BTreeSet<u64>,
    mut select: impl FnMut(u64, &PrimaryRoute) -> bool,
) -> Result<SourceCaseWork> {
    let (mut scanner, mut input) = open_scanner(root)?;
    let mut work = SourceCaseWork::default();
    let mut row = Vec::new();
    let mut catalog_end = None;
    let mut found_frontier = false;
    let last_evidence = interested.last().copied().unwrap_or(frontier).max(frontier);
    let mut focused_dependencies = BTreeSet::new();
    while input.read_until(b'\n', &mut row)? > 0 {
        let (seq, offset, kind, fields) = parse_prefix(&row)?;
        if seq == frontier {
            found_frontier = true;
            let new_end = offset.saturating_add(window_micros);
            match previous_window_end_micros {
                None => {
                    work.window_end_micros = new_end;
                    catalog_end = Some(u64::MAX);
                }
                Some(end) if offset < end => work.window_end_micros = end,
                Some(_) => {
                    work.window_end_micros = new_end;
                    catalog_end = Some(new_end);
                }
            }
        }
        let catalog_open = catalog_end.is_some_and(|end| offset < end);
        let resolving_evidence = seq <= last_evidence || !focused_dependencies.is_empty();
        if found_frontier && !resolving_evidence && !catalog_open {
            break;
        }
        if resolving_evidence || kind == b"primary_request" {
            scanner.observe(seq, kind, fields, &row)?;
        }
        if found_frontier {
            work.through_sequence = seq;
        }
        let lifecycle = if resolving_evidence
            && matches!(
                kind,
                b"wire_output_started" | b"wire_output" | b"capture_terminated"
            ) {
            Some(dependency_output(fields)?)
        } else {
            None
        };
        if (interested.contains(&seq)
            || lifecycle.is_some_and(|(dependency, _)| focused_dependencies.contains(&dependency)))
            && let Some(owner) = scanner.case_work_owner(seq, kind, fields)?
        {
            if let CaseWorkOwner::Dependency { sequence, .. } = owner {
                focused_dependencies.insert(sequence);
                work.owners.entry(sequence).or_insert_with(|| owner.clone());
            }
            work.owners.insert(seq, owner);
        }
        if catalog_open
            && kind == b"primary_request"
            && let Some(WindowFailureOwner::Request(route)) = scanner.request_owner(seq)?
            && select(seq, &route)
        {
            work.requests.insert(seq, route);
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
    for request in resolved {
        if !work.requests.contains_key(&request)
            && let Some(WindowFailureOwner::Request(route)) = scanner.request_owner(request)?
        {
            work.requests.insert(request, route);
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
            None if kind == SOURCE_TIMER_KIND.as_bytes() => {
                let timer: SourceTimerEvent = serde_json::from_slice(fields)?;
                return Ok(match timer.context.scope {
                    RequestScope::Case { case_id } => IdentityKind::Case
                        .sequence(self.epoch, case_id)
                        .map(CaseWorkOwner::Request),
                    RequestScope::Process if self.source_stopped => Some(CaseWorkOwner::Shutdown),
                    RequestScope::Process => {
                        Some(CaseWorkOwner::ProcessTask(timer.context.task_id))
                    }
                });
            }
            None if kind == b"capture_started" => seq,
            None if matches!(
                kind,
                b"wire_output_started"
                    | b"wire_output"
                    | b"wire_output_cancelled"
                    | b"capture_terminated"
            ) =>
            {
                parse(first_field(fields), "dependency sequence")?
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
