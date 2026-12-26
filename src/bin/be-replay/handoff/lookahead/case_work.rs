//! Queue Case references and admit sequence receipts against sealed membership.

use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Read},
};

use super::*;
use crate::round::{ArtifactStamp, SnapshotStamp, persist_serialized};
use serde::{Deserialize, Serialize};
use traffic_e2e::{
    E2eEventSessionDeferredFindings, policy_evidence,
    session::{self, CaseAssignment, case_dispatch},
};

impl Workflow {
    /// The sealed route summary already knows the earliest request for each
    /// method and Case pattern. Never scan the timeline to build a backlog.
    pub fn start_case_review(
        &mut self,
        target: &Path,
        base: &str,
        inventory: &[session::RecordedApi],
    ) -> Result<()> {
        if self.case_batch_active() && !self.case_catalog_changed(target)? {
            return Ok(());
        }
        let cases = inventory
            .iter()
            .map(|api| {
                Ok(CaseAssignment {
                    api: api.api.clone(),
                    group: api
                        .group
                        .clone()
                        .context("group all APIs before Case review")?,
                    scope: format!(
                        "api:{}",
                        api.case_pattern
                            .as_deref()
                            .context("missing Case pattern")?
                    ),
                    request_seq: api.first_seq,
                    findings: BTreeSet::new(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let required: BTreeSet<_> = cases.iter().map(|case| case.request_seq).collect();
        let mut window = Window {
            from_seq: required.first().copied().unwrap_or_default(),
            through_seq: required.last().copied().unwrap_or_default(),
            coverage: Some(WindowCoverage::new(required)),
            case_index: Some(CaseIndex::save(
                &crate::round::rounds_dir(target),
                &cases,
                catalog_fingerprint(target)?,
            )?),
            ..Window::default()
        };
        self.groups.retain_lookahead(|_| false);
        for case in &cases {
            self.groups.reopen(
                &case.group,
                WorkItem {
                    scope: case.scope.clone(),
                    sequences: [case.request_seq].into(),
                    apis: Vec::new(),
                },
                base,
            );
        }
        window.case_assignments = Some(cases);
        self.window = Some(window);
        self.preflight = Some(super::super::Preflight {
            id: Uuid::new_v4(),
            base: base.to_owned(),
        });
        Ok(())
    }

    pub fn case_batch_active(&self) -> bool {
        self.window
            .as_ref()
            .is_some_and(|window| window.case_assignments.is_some())
    }

    pub fn pending_case_deliveries(&self) -> BTreeSet<u64> {
        if !self.case_batch_active() {
            return BTreeSet::new();
        }
        self.pending_confirmation()
            .into_iter()
            .flat_map(|pending| pending.into_owned())
            .filter(|seq| self.groups.gap_for_sequence(*seq).is_none())
            .collect()
    }

    pub fn case_index_stamp(&self) -> Result<Option<ArtifactStamp>> {
        let Some(index) = self.window.as_ref().and_then(|w| w.case_index.as_ref()) else {
            return Ok(None);
        };
        Ok(Some(ArtifactStamp {
            path: index.path.clone(),
            stamp: index.stamp.context("Case index has not been loaded")?,
        }))
    }

    pub fn load_case_dispatch(&mut self, round_path: &Path) -> Result<()> {
        if let Some(window) = &mut self.window
            && let Some(index) = &mut window.case_index
        {
            window.case_assignments = Some(index.load(round_path)?);
        }
        Ok(())
    }

    pub fn case_catalog_changed(&self, target: &Path) -> Result<bool> {
        let Some(index) = self
            .window
            .as_ref()
            .and_then(|window| window.case_index.as_ref())
        else {
            return Ok(false);
        };
        Ok(index.catalog != catalog_fingerprint(target)?)
    }

    pub fn case_failure_observed(&self, attempt: &E2eEventSessionResult, seq: u64) -> bool {
        self.failure_observed(attempt, seq)
            && self
                .window
                .as_ref()
                .is_some_and(|window| window.case_assignments.is_some())
    }

    pub fn observe_case_failure(
        &mut self,
        target: &Path,
        recording: &Path,
        base: &str,
        attempt: &E2eEventSessionResult,
        seq: u64,
    ) -> Result<()> {
        self.rule_plans.retire_incompatible(target, base)?;
        let attempt_id = super::super::attempt_uuid(attempt)?;
        let same_failure = self.failure_observed(attempt, seq);
        let mut observed = BTreeSet::from([seq]);
        for summary in [
            attempt.events.deferred_findings.as_ref(),
            attempt.events.deferred_http_header_findings.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            observed.extend(deferred_sequences(summary)?);
        }
        let mut findings = self.pending_case_deliveries();
        findings.extend(&observed);
        let batch = case_dispatch(target, recording, seq, &findings, &attempt.report)?;
        let policy = self.policy_findings.pending_sequences();
        self.groups.retain_lookahead(|seq| policy.contains(&seq));
        self.api_cases = None;

        let required: BTreeSet<_> = batch
            .cases
            .iter()
            .map(|case| case.request_seq)
            .chain(batch.findings.keys().copied())
            .collect();
        let index = CaseIndex::save(
            &crate::round::rounds_dir(target),
            &batch.cases,
            catalog_fingerprint(target)?,
        )?;
        let mut window = Window {
            from_seq: seq,
            through_seq: batch.through_sequence,
            attempt_id: Some(attempt_id),
            coverage: Some(WindowCoverage::new(required.clone())),
            replayed_coverage_attempt: None,
            exchanges: batch.exchanges,
            case_index: Some(index),
            case_assignments: Some(batch.cases),
            ..Window::default()
        };
        if let Some(prior) = self
            .window
            .as_ref()
            .and_then(|window| window.coverage.as_ref())
        {
            window
                .coverage
                .as_mut()
                .expect("Case work coverage")
                .carry(prior, &required);
        }
        let coverage = window.coverage.as_mut().expect("Case work coverage");
        if let Some(candidate) = self
            .candidate
            .as_ref()
            .filter(|candidate| candidate.attempt_id == attempt_id && candidate.commit == base)
        {
            coverage.mark_applied(
                self.groups
                    .integrated_sequences(&candidate.included_fixes)
                    .chain(
                        self.rule_plans
                            .integrated_sequences(&candidate.included_rule_plans),
                    ),
            );
        }
        if !same_failure {
            for &finding in &observed {
                coverage.reopen(finding);
            }
        }
        for case in window.case_assignments.iter().flatten() {
            if !same_failure && !case.findings.is_disjoint(&observed) {
                coverage.reopen(case.request_seq);
            }
            window.requests.insert(
                case.request_seq,
                WindowOwner {
                    scope: case.scope.clone(),
                    group: Some(case.group.clone()),
                },
            );
            window.exchanges.insert(case.request_seq, case.request_seq);
            for &finding in &case.findings {
                window.exchanges.entry(finding).or_insert(case.request_seq);
            }
            if !coverage.acknowledged(case.request_seq) {
                self.groups.reopen(
                    &case.group,
                    WorkItem {
                        scope: case.scope.clone(),
                        sequences: [case.request_seq].into(),
                        apis: Vec::new(),
                    },
                    base,
                );
            }
        }
        for (finding, owner) in &batch.findings {
            window.exchanges.entry(*finding).or_insert(*finding);
            if coverage.acknowledged(*finding) {
                continue;
            }
            if let Some(owner) = owner
                && let Some(group) = &owner.group
            {
                self.groups.reopen(
                    group,
                    WorkItem {
                        scope: owner.scope.clone(),
                        sequences: [*finding].into(),
                        apis: Vec::new(),
                    },
                    base,
                );
            } else if *finding != seq {
                // Individual evidence with no known owner remains a review item.
                window
                    .unmatched
                    .insert(*finding, WindowMatchKind::DependencyRequest);
            }
        }
        let owner = batch.findings.get(&seq).cloned().flatten();
        let repeated = self
            .failure
            .as_ref()
            .is_some_and(|failure| failure.seq == seq && failure.attempt_id != attempt_id);
        let delivered = coverage.acknowledged(seq);
        self.preflight = None;
        self.window = Some(window);
        if same_failure && delivered {
            self.groups.release_empty_lookahead_assignments();
            return Ok(());
        }
        self.observe_failed_seq(base, attempt_id, seq, owner, repeated)
    }

    pub fn case_assignment_sequences(
        &self,
        target: &Path,
        recording: &Path,
        assignment: Uuid,
        scope: Option<&str>,
    ) -> Result<BTreeSet<u64>> {
        let mut sequences = self.assignment_sequences(assignment, scope)?;
        let Some(cases) = self
            .window
            .as_ref()
            .and_then(|window| window.case_assignments.as_ref())
        else {
            return Ok(sequences);
        };
        let requests = cases
            .iter()
            .filter(|case| sequences.contains(&case.request_seq))
            .map(|case| case.request_seq)
            .collect();
        for case in cases {
            if sequences.contains(&case.request_seq) {
                sequences.extend(&case.findings);
            }
        }
        for members in traffic_e2e::e2e_run::assigned_case_sequences(target, recording, &requests)?
            .into_values()
        {
            sequences.extend(members);
        }
        Ok(sequences)
    }

    /// Load sealed Case membership only for the worker's submitted sequences.
    /// Existing receipt validation still checks the assignment and delivery type.
    pub fn admit_case_receipt(
        &mut self,
        target: &Path,
        recording: &Path,
        group: &str,
        assignment: Uuid,
        submitted: &BTreeSet<u64>,
    ) -> Result<()> {
        let Some(window) = self.window.as_mut() else {
            return Ok(());
        };
        let Some(cases) = window.case_assignments.as_ref() else {
            return Ok(());
        };
        // The receipt handler checks the saved delivery when the lease has
        // already been released. A new delivery still needs a live assignment.
        let Ok(assigned) = self.groups.assignment_sequences(assignment, None) else {
            return Ok(());
        };
        let cases: Vec<_> = cases
            .iter()
            .filter(|case| case.group == group && assigned.contains(&case.request_seq))
            .collect();
        if cases.is_empty() {
            return Ok(());
        }
        let requested = cases.iter().map(|case| case.request_seq).collect();
        let mut members =
            traffic_e2e::e2e_run::assigned_case_sequences(target, recording, &requested)?;
        let coverage = window
            .coverage
            .as_mut()
            .context("missing Case work coverage")?;
        coverage.index_confirmations();
        let delivered: BTreeSet<_> = self
            .groups
            .ready_fixes()
            .flat_map(|fix| fix.sequences.iter().copied())
            .chain(
                self.rule_plans
                    .pending()
                    .flat_map(|plan| plan.sequences().iter().copied()),
            )
            .collect();
        for CaseAssignment {
            request_seq,
            scope,
            findings,
            ..
        } in cases
        {
            let mut case_members = members
                .remove(request_seq)
                .context("missing assigned Source Case")?;
            case_members.extend(findings);
            if submitted.contains(request_seq)
                && let Some(missing) = case_members.iter().find(|&seq| {
                    !(submitted.contains(seq)
                        || coverage.acknowledged(*seq)
                        || delivered.contains(seq)
                        || self
                            .groups
                            .gap_for_sequence(*seq)
                            .is_some_and(|gap| gap.group == group))
                })
            {
                anyhow::bail!(
                    "complete the Source sequences for Case {request_seq} before reporting its primary request (missing seq {missing}). Run be-replay sequences --assignment-id {assignment}"
                );
            }
            let checked: BTreeSet<_> = submitted.intersection(&case_members).copied().collect();
            self.groups
                .admit_members(group, assignment, scope, &checked)?;
            coverage.require(&checked);
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct CaseIndex {
    path: PathBuf,
    #[serde(skip)]
    stamp: Option<SnapshotStamp>,
    fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog: Option<String>,
}

impl CaseIndex {
    fn save(rounds: &Path, cases: &[CaseAssignment], catalog: Option<String>) -> Result<Self> {
        let bytes = serde_json::to_vec(cases)?;
        let fingerprint = policy_evidence::digest(&bytes);
        let path = Self::location(rounds, &fingerprint)?;
        let stamp = if let Some(stamp) = SnapshotStamp::read_artifact(&path)? {
            // A pre-existing path alone does not establish the identity of
            // the stored bytes. Reuse only a complete, matching index.
            let existing = fs::read(&path)?;
            ensure!(
                existing.strip_suffix(b"\n").unwrap_or(&existing) == bytes,
                "Case assignment index changed at {}",
                path.display()
            );
            stamp
        } else {
            persist_serialized(&path, &bytes)?;
            SnapshotStamp::read_artifact(&path)?.context("Case index disappeared")?
        };
        Ok(Self {
            path,
            stamp: Some(stamp),
            fingerprint,
            catalog,
        })
    }

    fn location(rounds: &Path, fingerprint: &str) -> Result<PathBuf> {
        let key = fingerprint
            .strip_prefix("sha256:")
            .context("invalid Case index digest")?;
        ensure!(
            key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid Case index digest"
        );
        Ok(rounds.join("api-cases").join(format!("{key}.json")))
    }

    // Older rounds kept their index in disposable attempt directories.
    // Promote verified legacy data and use the durable copy on subsequent reads.
    fn load(&mut self, round_path: &Path) -> Result<Vec<CaseAssignment>> {
        let durable = Self::location(
            round_path.parent().context("no round directory")?,
            &self.fingerprint,
        )?;
        if self.path == durable || durable.try_exists()? {
            self.path = durable.clone();
        }
        let mut file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(error).context(crate::round::MissingCaseIndex(self.path.clone()));
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("read Case assignments {}", self.path.display()));
            }
        };
        let metadata = file.metadata()?;
        let stamp = SnapshotStamp::from(&metadata);
        let mut bytes = Vec::with_capacity(metadata.len().try_into()?);
        file.read_to_end(&mut bytes)?;
        let json = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
        ensure!(
            policy_evidence::digest(json) == self.fingerprint
                && SnapshotStamp::read_artifact(&self.path)? == Some(stamp),
            "Case assignment index changed at {}",
            self.path.display()
        );
        let cases = serde_json::from_slice(json)?;
        self.stamp = Some(if self.path == durable {
            stamp
        } else {
            persist_serialized(&durable, json)?;
            self.path = durable;
            SnapshotStamp::read_artifact(&self.path)?.context("Case index disappeared")?
        });
        Ok(cases)
    }
}

fn catalog_fingerprint(target: &Path) -> Result<Option<String>> {
    match fs::read(target.join(api_catalog::PATH)) {
        Ok(bytes) => Ok(Some(policy_evidence::digest(&bytes))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("read the API catalog for Case dispatch"),
    }
}

#[derive(Deserialize)]
struct DeferredEvent {
    sequence: u64,
}

fn deferred_sequences(summary: &E2eEventSessionDeferredFindings) -> Result<BTreeSet<u64>> {
    let reader = BufReader::new(
        File::open(&summary.evidence)
            .with_context(|| format!("open deferred evidence {}", summary.evidence.display()))?,
    );
    let mut captured = 0;
    let mut sequences = BTreeSet::from([summary.first_sequence]);
    for row in reader.lines().take(summary.retained) {
        let event: DeferredEvent = serde_json::from_str(&row?)?;
        ensure!(
            event.sequence > 0,
            "deferred evidence has an invalid Source sequence"
        );
        sequences.insert(event.sequence);
        captured += 1;
    }
    ensure!(
        captured == summary.retained,
        "deferred evidence {} is incomplete",
        summary.evidence.display()
    );
    Ok(sequences)
}

#[cfg(test)]
mod index_tests {
    use super::*;

    #[test]
    fn legacy_assignments_survive_attempt_cleanup_and_reject_corruption() -> Result<()> {
        let root = tempfile::tempdir()?;
        let round = root.path().join("replay-rounds/branch.json");
        let attempt = root.path().join("attempt");
        let mut index = CaseIndex::save(
            &attempt,
            &[CaseAssignment {
                api: "GET /a".into(),
                scope: "api:/a".into(),
                group: "a".into(),
                request_seq: 45,
                findings: [48].into(),
            }],
            None,
        )?;
        let original = index.path.clone();
        assert_eq!(index.load(&round)?[0].request_seq, 45);
        fs::remove_dir_all(attempt)?;
        index.path = original;
        assert!(index.load(&round)?[0].findings.contains(&48));
        fs::remove_file(&index.path)?;
        assert!(
            index
                .load(&round)
                .unwrap_err()
                .is::<crate::round::MissingCaseIndex>()
        );
        fs::write(&index.path, b"[]")?;
        assert!(
            index
                .load(&round)
                .unwrap_err()
                .to_string()
                .contains("index changed")
        );
        Ok(())
    }
}
