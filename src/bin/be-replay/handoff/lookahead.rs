//! Match coverage and ownership decisions for a failed attempt's Source window.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use traffic_e2e::{
    E2eEventSessionResult,
    config::api_catalog,
    session::{DispatchWindow, WindowMatchKind, WindowOwner},
};
use uuid::Uuid;

use super::{
    Ownership, OwnershipRejection, Registration, Task, WorkItem, Workflow,
    confirmation::WindowCoverage, read_sequence_file, validate_scope,
};

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Window {
    pub from_seq: u64,
    pub through_seq: u64,
    // The attempt that opened the window also owns its Source-only analysis task.
    #[serde(default)]
    pub attempt_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<WindowCoverage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replayed_coverage_attempt: Option<Uuid>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "sequence_entries"
    )]
    exchanges: BTreeMap<u64, u64>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "sequence_entries"
    )]
    requests: BTreeMap<u64, WindowOwner>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "sequence_entries"
    )]
    unmatched: BTreeMap<u64, WindowMatchKind>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "sequence_entries"
    )]
    unresolved: BTreeMap<u64, (WindowMatchKind, String)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    proofs: Vec<OwnershipProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration: Option<Registration>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    disputes: Vec<OwnershipDispute>,
}

mod corrections;
pub(super) use corrections::OwnershipDispute;

mod sequence_entries {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

    // Preserve numeric sequence keys in the persisted list of pairs.
    pub(super) fn serialize<S: Serializer, V: Serialize>(
        entries: &BTreeMap<u64, V>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(entries)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>, V: Deserialize<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<u64, V>, D::Error> {
        let entries = Vec::<(u64, V)>::deserialize(deserializer)?;
        let length = entries.len();
        let entries: BTreeMap<_, _> = entries.into_iter().collect();
        if entries.len() != length {
            return Err(D::Error::custom(
                "duplicate Source sequence in lookahead snapshot",
            ));
        }
        Ok(entries)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct OwnershipProof {
    sequences: BTreeSet<u64>,
    evidence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    request_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claimed_by: Option<Uuid>,
}

impl Window {
    pub(super) fn reset_replayed_coverage(&mut self) {
        self.replayed_coverage_attempt = None;
    }

    pub(super) fn has_window_sequence(&self, seq: u64) -> bool {
        (self.from_seq..=self.through_seq).contains(&seq)
    }

    pub(super) fn is_unresolved(&self, seq: u64) -> bool {
        self.unresolved.contains_key(&seq)
    }

    pub(super) fn is_unowned(&self, seq: u64) -> bool {
        self.unmatched.contains_key(&seq) || self.is_unresolved(seq)
    }

    pub(super) fn resolve_ownership(&mut self, seq: u64) {
        self.unmatched.remove(&seq);
        self.unresolved.remove(&seq);
    }

    pub(super) fn handoff(&self) -> Value {
        json!({
            "from_seq": self.from_seq,
            "through_seq": self.through_seq,
            "pending_ownership": self.unmatched.len(),
            "unresolved": self.unresolved.len(),
        })
    }

    fn task(&self, run_key: &str, attempt_id: Uuid) -> Task {
        Task::lookahead(
            run_key,
            &attempt_id.simple().to_string(),
            self.from_seq,
            self.through_seq,
            self.unowned_exchanges().len(),
            self.disputes.len(),
        )
    }

    fn unowned_exchanges(&self) -> BTreeSet<u64> {
        let mut seen = BTreeSet::new();
        self.unmatched
            .keys()
            .chain(self.unresolved.keys())
            .copied()
            .filter(|seq| seen.insert(self.exchanges.get(seq).copied().unwrap_or(*seq)))
            .collect()
    }

    fn unowned_linked_to(&self, sequences: &BTreeSet<u64>) -> BTreeSet<u64> {
        let anchors: BTreeSet<_> = sequences
            .iter()
            .filter_map(|seq| self.exchanges.get(seq).copied())
            .collect();
        self.exchanges
            .iter()
            .filter_map(|(&seq, anchor)| {
                (anchors.contains(anchor)
                    && (self.unmatched.contains_key(&seq) || self.unresolved.contains_key(&seq)))
                .then_some(seq)
            })
            .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowFinding {
    sequences_file: PathBuf,
    scope: Option<String>,
    group: Option<String>,
    evidence: String,
}

fn replayed_driver_exclusions(
    attempt: &traffic_e2e::E2eEventSessionResult,
    after: u64,
    through: u64,
) -> Result<BTreeSet<u64>> {
    #[derive(Deserialize)]
    struct Report {
        #[serde(default)]
        finalized: bool,
        #[serde(default)]
        session_dependency_exclusions: Vec<Exclusion>,
    }
    #[derive(Deserialize)]
    struct Exclusion {
        sequence: u64,
        proof: String,
    }
    let file = match std::fs::File::open(&attempt.report) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(error) => return Err(error).context("read Replay driver-exclusion evidence"),
    };
    let report: Report = serde_json::from_reader(std::io::BufReader::new(file))
        .context("decode Replay driver-exclusion evidence")?;
    Ok(report
        .session_dependency_exclusions
        .into_iter()
        .filter(|exclusion| {
            report.finalized
                && !exclusion.proof.is_empty()
                && after < exclusion.sequence
                && exclusion.sequence <= through
        })
        .map(|exclusion| exclusion.sequence)
        .collect())
}

impl Workflow {
    pub fn replayed_failures_need_check(
        &self,
        attempt: &traffic_e2e::E2eEventSessionResult,
    ) -> bool {
        attempt.events.last_sequence.is_some()
            && self.window.as_ref().is_some_and(|window| {
                window.coverage.is_some()
                    && super::attempt_uuid(attempt)
                        .is_ok_and(|id| window.replayed_coverage_attempt != Some(id))
            })
    }

    pub fn check_replayed_failures(
        &mut self,
        attempt: &traffic_e2e::E2eEventSessionResult,
        failed_sequence: u64,
    ) -> Result<bool> {
        if !self.replayed_failures_need_check(attempt) {
            return Ok(false);
        }
        let last_matched = attempt.events.last_sequence.expect("matched Source prefix");
        let through = last_matched.min(failed_sequence.saturating_sub(1));
        let retry_crossed = self.retry_crossed(attempt, through);
        let window = self.window.as_mut().expect("active window to check");
        // A previous frontier can add a sequence to coverage even when it is
        // outside the Source match inventory. Replay can close that unassigned
        // failure after passing it. Window matches still require their receipts.
        let exchanges = &window.exchanges;
        let owners = self.owners.read()?;
        let coverage = window.coverage.as_mut().expect("active window coverage");
        coverage.mark_replayed_failures(through, |seq| {
            !exchanges.contains_key(&seq) && !owners.contains_key(&seq.to_string())
        });
        if let Some((seq, group)) = retry_crossed {
            self.groups.dismiss_gap(&group, seq);
            self.groups.consume_lookahead(&group, &[seq].into());
            coverage.mark_applied([seq]);
        }
        if attempt.engine_revision.is_some() {
            // A later failure does not invalidate earlier events matched on
            // the retry. Use that prefix as the gap's verification.
            let frontier = attempt
                .events
                .expected
                .as_ref()
                .and_then(|event| event["sequence"].as_u64())
                .unwrap_or(failed_sequence)
                .min(failed_sequence);
            let proven_through = frontier.saturating_sub(1);
            let exclusions = if proven_through > through
                && self
                    .groups
                    .has_stale_gap_between(through, proven_through, attempt)
            {
                replayed_driver_exclusions(attempt, through, proven_through)?
            } else {
                BTreeSet::new()
            };
            coverage.mark_applied(self.groups.verify_replayed_gaps(
                through,
                &exclusions,
                attempt,
                &self.policy_findings.pending_sequences(),
            ));
        }
        if let Some(cases) = &self.api_cases {
            let pending_policy = self.policy_findings.pending_sequences();
            let verified: BTreeSet<_> = cases
                .sequences()
                .filter(|seq| *seq <= through && !pending_policy.contains(seq))
                .collect();
            coverage.mark_applied(verified.iter().copied());
            self.groups.retain_lookahead(|seq| !verified.contains(&seq));
            self.groups.release_empty_lookahead_assignments();
        }
        window.replayed_coverage_attempt = Some(super::attempt_uuid(attempt)?);
        Ok(true)
    }

    pub fn defer_failure_window(
        &mut self,
        target: &Path,
        recording: &Path,
        base: &str,
        attempt: &E2eEventSessionResult,
        seq: u64,
    ) -> Result<bool> {
        let attempt_id = super::attempt_uuid(attempt)?;
        if self
            .failure
            .as_ref()
            .is_some_and(|failure| failure.attempt_id == attempt_id && failure.seq == seq)
        {
            return Ok(false);
        }
        self.failure = Some(super::Failure {
            attempt_id,
            seq,
            triage_only: true,
            ownership_rejection: None,
        });
        if self.failure_owner(seq)?.is_none()
            && let Some(owner) = traffic_e2e::session::failed_event_owner(target, recording, seq)?
            && let Some(group) = owner.group
        {
            self.set_owner(
                Ownership {
                    seq,
                    scope: owner.scope,
                    group,
                },
                base,
            )?;
        }
        Ok(true)
    }

    pub(super) fn reuse_window(
        &mut self,
        base: &str,
        attempt_id: Uuid,
        seq: u64,
        owner: Option<WindowOwner>,
    ) -> Result<()> {
        let window = self.window.as_mut().context("no active lookahead window")?;
        window
            .coverage
            .as_mut()
            .context("no window coverage")?
            .reopen(seq);
        window.unmatched.remove(&seq);
        window.unresolved.remove(&seq);
        self.observe_failed_seq(base, attempt_id, seq, owner, true)
    }

    pub(super) fn observe_window(
        &mut self,
        base: &str,
        attempt_id: Uuid,
        seq: u64,
        dispatch: DispatchWindow,
    ) -> Result<()> {
        let (unresolved, proofs, prior_coverage) = self
            .window
            .take()
            .map(|window| (window.unresolved, window.proofs, window.coverage))
            .unwrap_or_default();
        let mut coverage =
            WindowCoverage::new(dispatch.matches.keys().copied().chain([seq]).collect());
        let samples: BTreeSet<_> = self
            .api_cases
            .iter()
            .flat_map(super::api_cases::ApiCases::sequences)
            .collect();
        coverage.require(&samples);
        if let Some(prior) = prior_coverage {
            coverage.carry(&prior, &samples);
        }
        coverage.reopen(seq);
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
        let mut window = Window {
            from_seq: dispatch.from_seq,
            through_seq: dispatch.through_seq,
            attempt_id: Some(attempt_id),
            coverage: Some(coverage),
            replayed_coverage_attempt: None,
            exchanges: dispatch
                .matches
                .iter()
                .map(|(&seq, entry)| (seq, entry.exchange_sequence))
                .collect(),
            requests: BTreeMap::new(),
            unmatched: BTreeMap::new(),
            unresolved,
            proofs,
            registration: None,
            disputes: Vec::new(),
        };
        let bounds = window.from_seq..=window.through_seq;
        window
            .unresolved
            .retain(|event, _| dispatch.matches.contains_key(event) && *event != seq);
        window.proofs.retain_mut(|proof| {
            proof.sequences.retain(|event| bounds.contains(event));
            !proof.sequences.is_empty()
        });
        let policy_repairs = self.policy_findings.pending_sequences();
        self.groups.retain_lookahead(|event| {
            policy_repairs.contains(&event)
                || ((event == seq
                    || dispatch.matches.contains_key(&event)
                    || samples.contains(&event))
                    && !window
                        .coverage
                        .as_ref()
                        .is_some_and(|coverage| coverage.acknowledged(event)))
        });
        let ready: BTreeSet<_> = self
            .groups
            .ready_fixes()
            .flat_map(|fix| {
                fix.sequences
                    .iter()
                    .map(|&sequence| (fix.group.as_str(), sequence))
            })
            .collect();
        let mut work = BTreeMap::<(String, String), BTreeSet<u64>>::new();
        let owners = self.owners.read()?;
        for (sequence, entry) in dispatch.matches {
            if entry.kind == WindowMatchKind::PrimaryRequest
                && let Some(owner) = entry.owner.as_ref().filter(|owner| owner.group.is_some())
            {
                window.requests.insert(sequence, owner.clone());
            }
            if sequence == seq {
                continue;
            }
            let owner = owners
                .get(&sequence.to_string())
                .or_else(|| owners.get(&entry.exchange_sequence.to_string()))
                .cloned()
                .or_else(|| {
                    let owner = entry.owner?;
                    Some(Ownership {
                        seq: sequence,
                        scope: owner.scope,
                        group: owner.group?,
                    })
                });
            if let Some(owner) = owner {
                if !window
                    .coverage
                    .as_ref()
                    .is_some_and(|coverage| coverage.acknowledged(sequence))
                    && !ready.contains(&(owner.group.as_str(), sequence))
                    && !self.ready_rule_covers(&owner.group, sequence)
                {
                    work.entry((owner.group, owner.scope))
                        .or_default()
                        .insert(sequence);
                }
            } else if !window.unresolved.contains_key(&sequence) {
                window.unmatched.insert(sequence, entry.kind);
            }
        }
        for ((group, scope), sequences) in work {
            self.groups.reopen(
                &group,
                WorkItem {
                    scope,
                    sequences,
                    apis: Vec::new(),
                },
                base,
            );
        }
        let repeated = self
            .failure
            .as_ref()
            .is_some_and(|failure| failure.seq == seq);
        self.window = Some(window);
        self.observe_failed_seq(base, attempt_id, seq, dispatch.failure_owner, repeated)?;
        self.enqueue_api_cases(base);
        Ok(())
    }

    fn observe_failed_seq(
        &mut self,
        base: &str,
        attempt_id: Uuid,
        seq: u64,
        owner: Option<WindowOwner>,
        dismiss_gap: bool,
    ) -> Result<()> {
        self.failure = Some(super::Failure {
            attempt_id,
            seq,
            triage_only: false,
            ownership_rejection: None,
        });
        if let Some(owner) = self.owners.read()?.get(&seq.to_string()).cloned() {
            if dismiss_gap {
                self.groups.dismiss_gap(&owner.group, seq);
            }
            self.groups.refresh_pending_evidence(&owner.group, seq);
            self.enqueue_owner(&owner, base);
            self.assign_linked(&owner, base)?;
        } else if let Some(owner) = owner
            && let Some(group) = owner.group
        {
            self.set_owner(
                Ownership {
                    seq,
                    scope: owner.scope,
                    group,
                },
                base,
            )?;
        }
        self.groups.release_empty_lookahead_assignments();
        Ok(())
    }

    pub fn lookahead_task(&self, run_key: &str, attempt_id: &str) -> Option<Task> {
        let window = self.window.as_ref()?;
        if window.unmatched.is_empty() {
            return None;
        }
        self.lookahead_delivery_task(run_key, attempt_id)
    }

    pub fn lookahead_delivery_task(&self, run_key: &str, attempt_id: &str) -> Option<Task> {
        let window = self.window.as_ref()?;
        let failure = self.failure.as_ref()?;
        if failure.triage_only || failure.attempt_id != attempt_id.parse::<Uuid>().ok()? {
            return None;
        }
        Some(window.task(run_key, window.attempt_id?))
    }

    pub fn lookahead_task_sequences(&self, run_key: &str, task_id: &str) -> Result<BTreeSet<u64>> {
        let window = self.window.as_ref().context("no active lookahead window")?;
        let attempt = window
            .attempt_id
            .context("inspect status to refresh the lookahead window")?;
        let task = window.task(run_key, attempt);
        ensure!(task.id() == task_id, "stale lookahead task; inspect status");
        Ok(window.unowned_exchanges())
    }

    pub fn apply_lookahead_findings(
        &mut self,
        root: &Path,
        base: &str,
        directory: &Path,
        findings: Vec<WindowFinding>,
    ) -> Result<()> {
        let window = self.window.as_mut().context("no active lookahead window")?;
        ensure!(
            !findings.is_empty(),
            "submit at least one lookahead finding"
        );
        let mut covered = BTreeSet::new();
        for finding in findings {
            ensure!(
                !finding.evidence.trim().is_empty(),
                "lookahead findings require evidence"
            );
            let mut sequences = read_sequence_file(&directory.join(finding.sequences_file))?;
            sequences.extend(window.unowned_linked_to(&sequences));
            let owner = match (finding.scope, finding.group) {
                (Some(scope), Some(group)) => {
                    api_catalog::validate_group(&group)?;
                    validate_scope(&scope)?;
                    let mut owner = Ownership {
                        seq: 0,
                        scope,
                        group,
                    };
                    owner.resolve_api(root)?;
                    Some(owner)
                }
                (None, None) => None,
                _ => anyhow::bail!("lookahead ownership requires both scope and group"),
            };
            let mut pending = BTreeSet::new();
            for seq in sequences {
                ensure!(covered.insert(seq), "seq {seq} appears in several findings");
                if window.unmatched.contains_key(&seq)
                    || (owner.is_some() && window.unresolved.contains_key(&seq))
                {
                    pending.insert(seq);
                    continue;
                }
                let accepted = self
                    .owners
                    .read()?
                    .get(&seq.to_string())
                    .filter(|_| (window.from_seq < seq) && (seq <= window.through_seq));
                ensure!(
                    accepted.is_some_and(|accepted| owner.as_ref().is_none_or(|owner| {
                        (accepted.group == owner.group) && (accepted.scope == owner.scope)
                    })) || (owner.is_none() && window.unresolved.contains_key(&seq)),
                    "seq {seq} is not an outstanding or matching ownership decision for this task"
                );
            }
            match owner {
                Some(owner) if !pending.is_empty() => {
                    window.proofs.push(OwnershipProof {
                        sequences: pending.clone(),
                        evidence: finding.evidence,
                        request_seq: None,
                        claimed_by: None,
                    });
                    let owners = self.owners.edit()?;
                    for &seq in &pending {
                        owners.insert(
                            seq.to_string(),
                            Ownership {
                                seq,
                                ..owner.clone()
                            },
                        );
                        window.unresolved.remove(&seq);
                    }
                    self.groups.reopen(
                        &owner.group,
                        WorkItem {
                            scope: owner.scope,
                            sequences: pending,
                            apis: Vec::new(),
                        },
                        base,
                    );
                }
                Some(_) => {}
                None => {
                    for seq in pending {
                        if let Some(kind) = window.unmatched.get(&seq) {
                            window
                                .unresolved
                                .insert(seq, (*kind, finding.evidence.clone()));
                        }
                    }
                }
            }
        }
        window.unmatched.retain(|seq, _| !covered.contains(seq));
        Ok(())
    }

    pub(super) fn claim(&mut self, claim: Claim, head: &str) -> Result<()> {
        let window = self.window.as_mut().context("no active lookahead window")?;
        ensure!(
            !claim.evidence.trim().is_empty(),
            "a claim requires Source ownership evidence"
        );
        ensure!(
            !claim.sequences.is_empty(),
            "a claim requires dependency sequences"
        );
        ensure!(
            window
                .requests
                .get(&claim.request_seq)
                .is_some_and(|request| {
                    (request.group.as_deref() == Some(claim.group.as_str()))
                        && (request.scope == claim.scope)
                }),
            "claim must reference a primary request in the assignment's API scope and active window",
        );
        if window.proofs.iter().any(|proof| {
            proof.claimed_by == Some(claim.assignment_id)
                && proof.request_seq == Some(claim.request_seq)
                && proof.evidence == claim.evidence
                && claim.sequences.is_subset(&proof.sequences)
        }) {
            return Ok(());
        }
        let base = if self.groups.has_reservation(&claim.group) {
            self.groups
                .assignment_base(&claim.group, claim.assignment_id)?
                .to_owned()
        } else {
            ensure!(
                window.coverage.as_ref().is_some_and(
                    |coverage| coverage.confirmed_assignment(&claim.group, claim.assignment_id)
                ) || self
                    .groups
                    .delivered_assignment(&claim.group, claim.assignment_id),
                "supplemental claim must identify a completed assignment for this group"
            );
            head.to_owned()
        };
        let mut sequences = claim.sequences;
        sequences.extend(window.unowned_linked_to(&sequences));
        let mut new = BTreeSet::new();
        for seq in sequences {
            ensure!(
                seq > claim.request_seq,
                "dependency seq {seq} must follow its primary request"
            );
            if self
                .owners
                .read()?
                .get(&seq.to_string())
                .is_some_and(|owner| (owner.group == claim.group) && (owner.scope == claim.scope))
                && window.from_seq < seq
                && seq <= window.through_seq
            {
                continue;
            }
            let kind = window
                .unmatched
                .get(&seq)
                .copied()
                .or_else(|| window.unresolved.get(&seq).map(|(kind, _)| *kind));
            ensure!(
                matches!(
                    kind,
                    Some(WindowMatchKind::DependencyRequest | WindowMatchKind::DependencyOutput)
                ),
                "seq {seq} is not an unowned dependency event in the active window"
            );
            ensure!(
                !window.disputes.iter().any(|d| d.covers(window, seq)),
                "disputed ownership requires analyst review"
            );
            new.insert(seq);
        }
        if !new.is_empty() {
            window.proofs.push(OwnershipProof {
                sequences: new.clone(),
                evidence: claim.evidence,
                request_seq: Some(claim.request_seq),
                claimed_by: Some(claim.assignment_id),
            });
            let owners = self.owners.edit()?;
            for &seq in &new {
                window.unmatched.remove(&seq);
                window.unresolved.remove(&seq);
                owners.insert(
                    seq.to_string(),
                    Ownership {
                        seq,
                        scope: claim.scope.clone(),
                        group: claim.group.clone(),
                    },
                );
            }
            self.groups.reopen(
                &claim.group,
                WorkItem {
                    scope: claim.scope,
                    sequences: new,
                    apis: Vec::new(),
                },
                &base,
            );
        }
        Ok(())
    }

    pub fn assignment_sequences(&self, id: Uuid, scope: Option<&str>) -> Result<BTreeSet<u64>> {
        self.groups.assignment_sequences(id, scope)
    }

    pub(super) fn assign_linked(&mut self, owner: &Ownership, base: &str) -> Result<()> {
        let Some(window) = &mut self.window else {
            return Ok(());
        };
        let sequences = window.unowned_linked_to(&[owner.seq].into());
        if sequences.is_empty() {
            return Ok(());
        }
        let owners = self.owners.edit()?;
        for &seq in &sequences {
            window.unmatched.remove(&seq);
            window.unresolved.remove(&seq);
            owners.insert(
                seq.to_string(),
                Ownership {
                    seq,
                    ..owner.clone()
                },
            );
        }
        self.groups.reopen(
            &owner.group,
            WorkItem {
                scope: owner.scope.clone(),
                sequences,
                apis: Vec::new(),
            },
            base,
        );
        Ok(())
    }

    pub(super) fn reject_ownership(
        &mut self,
        group: &str,
        assignment_id: Uuid,
        attempt_id: Uuid,
        seq: u64,
        evidence: String,
    ) -> Result<()> {
        let failure = self
            .failure
            .as_ref()
            .filter(|failure| failure.seq == seq && failure.attempt_id == attempt_id)
            .context("ownership rejection belongs to the current failed attempt")?;
        ensure!(
            !evidence.trim().is_empty(),
            "ownership rejection requires Source evidence"
        );
        let Some(previous_owner) = self.owners.read()?.get(&seq.to_string()).cloned() else {
            ensure!(
                failure.ownership_rejection.as_ref().is_some_and(|prior| {
                    prior.previous_owner.group == group
                        && prior.assignment_id == assignment_id
                        && prior.evidence == evidence
                }),
                "the failed sequence has no current owner"
            );
            return Ok(());
        };
        ensure!(
            previous_owner.group == group,
            "only the assigned group can reject ownership"
        );
        self.groups
            .validate_delivery_sequences(group, assignment_id, &[seq].into())?;

        let pending = self
            .pending_confirmation()
            .context("no active confirmation window")?;
        ensure!(
            pending.contains(&seq),
            "the failed sequence already has a delivery"
        );
        let window = self.window.as_ref().expect("active confirmation window");
        let mut affected = BTreeSet::from([seq]);
        let exchange = window.exchanges.get(&seq).copied();
        if let Some(exchange) = exchange {
            let owners = self.owners.read()?;
            for &sibling in pending.range(exchange..) {
                if sibling != seq
                    && window.exchanges.get(&sibling) == Some(&exchange)
                    && owners.get(&sibling.to_string()).is_some_and(|owner| {
                        owner.group == group && owner.scope == previous_owner.scope
                    })
                {
                    affected.insert(sibling);
                }
            }
        }
        self.policy_findings.require_finding_delivery(&affected)?;
        ensure!(
            affected
                .iter()
                .all(|&seq| self.groups.gap_for_sequence(seq).is_none()),
            "complete the reported engine gap before reopening ownership"
        );

        let window = self.window.as_mut().expect("active confirmation window");
        if let Some(exchange) = exchange {
            let primary = window.requests.contains_key(&exchange);
            for &sibling in &affected {
                if sibling == seq {
                    continue;
                }
                let kind = match (primary, sibling == exchange) {
                    (true, true) => WindowMatchKind::PrimaryRequest,
                    (true, false) => WindowMatchKind::PrimaryOutput,
                    (false, true) => WindowMatchKind::DependencyRequest,
                    (false, false) => WindowMatchKind::DependencyOutput,
                };
                window.unmatched.insert(sibling, kind);
            }
        }
        self.groups.withdraw_lookahead(group, &affected);
        let owners = self.owners.edit()?;
        for &seq in &affected {
            owners.remove(&seq.to_string());
        }
        window.proofs.retain_mut(|proof| {
            proof.sequences.retain(|seq| !affected.contains(seq));
            !proof.sequences.is_empty()
        });
        self.failure
            .as_mut()
            .expect("current failure")
            .ownership_rejection = Some(OwnershipRejection {
            previous_owner,
            assignment_id,
            evidence,
        });
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Claim {
    group: String,
    assignment_id: Uuid,
    scope: String,
    request_seq: u64,
    sequences: BTreeSet<u64>,
    evidence: String,
}

pub(super) fn api_scope_path(scope: &str) -> Option<&str> {
    let api = scope.strip_prefix("api:")?;
    if api.starts_with('/') {
        return (!api.contains(char::is_whitespace)).then_some(api);
    }
    let (method, path) = api.split_once(' ')?;
    (!method.is_empty()
        && method
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte == b'-')
        && path.starts_with('/')
        && !path.contains(char::is_whitespace))
    .then_some(path)
}
