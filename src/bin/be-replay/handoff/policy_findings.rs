//! Carry reviewed differences through repair delivery and Replay verification.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use traffic_e2e::{
    E2eEventSessionResult, build_info,
    config::{api_catalog, reviewed_requests},
    e2e_run::E2eEventSessionIdentity,
    replay::report::writer::{policy_inference_path, policy_inference_preview_path},
};

use super::{Fix, Ownership, WorkItem, Workflow, is_ancestor, validate_scope};
use crate::event_session::{policy_review::ReviewTrace, timer_review::FROZEN};

mod request_retry;
mod timer_plan_fix;
use timer_plan_fix::TimerPlanFix;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum PolicyDisposition {
    Approved { owner: Option<PolicyOwner> },
    TargetDefect { scope: String, group: String },
    EngineGap { owner: Option<PolicyOwner> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicyOwner {
    scope: String,
    group: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct PolicyFinding {
    id: String,
    seq: u64,
    strategy: Value,
    evidence: String,
    disposition: PolicyDisposition,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<Ownership>,
    #[serde(default)]
    implementer_checked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    candidate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timer_plan_fix: Option<TimerPlanFix>,
    #[serde(skip_serializing_if = "Option::is_none")]
    engine_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observation: Option<Observation>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Observation {
    attempt_id: String,
    seq: u64,
    inference_file: PathBuf,
}

impl Observation {
    fn new(attempt: &E2eEventSessionResult, seq: u64, timer: bool) -> Self {
        let finalized = policy_inference_path(&attempt.report);
        let inference_file = if timer {
            attempt.report.with_file_name(FROZEN)
        } else if finalized.is_file() {
            finalized
        } else {
            policy_inference_preview_path(&attempt.report)
        };
        Self {
            attempt_id: attempt.attempt_id.clone(),
            seq,
            inference_file,
        }
    }
}

impl PolicyFinding {
    pub(crate) fn new(
        id: String,
        seq: u64,
        strategy: Value,
        evidence: String,
        disposition: PolicyDisposition,
    ) -> Result<Self> {
        ensure!(
            seq > 0,
            "policy finding requires a valid Source sample sequence"
        );
        let scope = match &disposition {
            PolicyDisposition::Approved { owner } | PolicyDisposition::EngineGap { owner } => {
                owner.as_ref().map(|owner| (&owner.scope, &owner.group))
            }
            PolicyDisposition::TargetDefect { scope, group } => Some((scope, group)),
        };
        let owner = scope.map(|(scope, group)| Ownership {
            seq,
            scope: scope.clone(),
            group: group.clone(),
        });
        Ok(Self {
            id,
            seq,
            strategy,
            evidence,
            disposition,
            owner,
            implementer_checked: false,
            candidate: None,
            timer_plan_fix: None,
            engine_revision: None,
            observation: None,
        })
    }

    fn is_timer(&self) -> bool {
        self.strategy["kind"] == "timer_plan"
    }

    fn is_pending_check(&self) -> bool {
        !matches!(self.disposition, PolicyDisposition::TargetDefect { .. })
            && !self.implementer_checked
    }

    fn is_pending_fix(&self) -> bool {
        matches!(self.disposition, PolicyDisposition::TargetDefect { .. })
            && self.candidate.is_none()
            && self.timer_plan_fix.is_none()
    }

    fn verified_by_reviewed_request(
        &self,
        root: &Path,
        base: &str,
        attempt: &E2eEventSessionResult,
    ) -> Result<bool> {
        if attempt.target_commit.as_deref() != Some(base) || !self.is_reviewed_request_gap() {
            return Ok(false);
        }
        let policies = reviewed_requests::load(root)?;
        if !policies
            .values()
            .any(|policy| self.request_policy_covers_location(policy))
        {
            return Ok(false);
        }
        let request = traffic_e2e::session::dependency(&attempt.recording_root, self.seq)?;
        Ok(self.exact_request_selectors(&policies, &request) == 1)
    }

    fn is_reviewed_request_gap(&self) -> bool {
        matches!(self.disposition, PolicyDisposition::EngineGap { .. })
            && (self.is_mysql_request_location() || self.http_query_parameter().is_some())
    }

    fn is_mysql_request_location(&self) -> bool {
        self.strategy["location"]
            .as_str()
            .is_some_and(|location| location.starts_with("/literals/"))
    }

    fn http_query_parameter(&self) -> Option<String> {
        if self.strategy["codec"] != "http" || self.strategy["rule"] != "builtin.identity" {
            return None;
        }
        let location = self.strategy["location"].as_str()?;
        let (name, occurrence) = location.strip_prefix("/uri/query/")?.rsplit_once('/')?;
        occurrence.parse::<usize>().ok()?;
        Some(name.replace("~1", "/").replace("~0", "~"))
    }

    fn request_policy_covers_location(&self, policy: &reviewed_requests::RequestPolicy) -> bool {
        match policy {
            reviewed_requests::RequestPolicy::MysqlQuery { .. } => self.is_mysql_request_location(),
            reviewed_requests::RequestPolicy::HttpQuery(query) => self
                .http_query_parameter()
                .is_some_and(|name| query.names().any(|field| field == &name)),
            reviewed_requests::RequestPolicy::RedisHashField { .. }
            | reviewed_requests::RequestPolicy::RedisPublish { .. }
            | reviewed_requests::RequestPolicy::RedisSigv4Expiry { .. } => false,
        }
    }

    fn exact_request_selectors(
        &self,
        policies: &reviewed_requests::RequestPolicies,
        request: &Value,
    ) -> usize {
        policies
            .values()
            .filter(|policy| {
                self.request_policy_covers_location(policy)
                    && policy.validate_example(request).is_ok()
            })
            .count()
    }

    fn covered_by(&self, fix: &Fix) -> bool {
        self.assigned_to(fix) && fix.policy_findings.contains(&self.id)
    }

    fn assigned_to(&self, fix: &Fix) -> bool {
        matches!(&self.disposition, PolicyDisposition::TargetDefect { group, .. } if *group == fix.group)
            && fix.sequences.contains(&self.seq)
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct PolicyFindings {
    #[serde(default)]
    open: BTreeMap<String, PolicyFinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    checked_attempt: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    checked_findings: BTreeSet<String>,
}

impl PolicyFindings {
    pub(super) fn is_empty(&self) -> bool {
        self.open.is_empty()
    }

    pub(super) fn for_group(&self, group: &str) -> Vec<&PolicyFinding> {
        self.open
            .values()
            .filter(|finding| {
                finding
                    .owner
                    .as_ref()
                    .is_some_and(|owner| owner.group == group)
            })
            .collect()
    }

    pub(super) fn pending_sequences(&self) -> BTreeSet<u64> {
        self.open
            .values()
            .filter(|finding| finding.is_pending_fix() || finding.is_pending_check())
            .map(|finding| finding.seq)
            .collect()
    }

    pub(super) fn require_finding_delivery(&self, sequences: &BTreeSet<u64>) -> Result<()> {
        if let Some(finding) = self.open.values().find(|finding| {
            (finding.is_pending_fix() || finding.is_pending_check())
                && sequences.contains(&finding.seq)
        }) {
            anyhow::bail!(
                "Source sequence {} requires a reviewed policy fix or policy_checks receipt",
                finding.seq
            );
        }
        Ok(())
    }

    pub(super) fn uncovered<'a>(
        &self,
        fixes: impl Iterator<Item = &'a Fix> + Clone,
    ) -> Option<u64> {
        self.open
            .values()
            .filter(|finding| finding.is_pending_fix())
            .find(|finding| !fixes.clone().any(|fix| finding.covered_by(fix)))
            .map(|finding| finding.seq)
    }

    pub(super) fn validate_fix(&self, fix: &Fix) -> Result<()> {
        ensure!(
            !self
                .open
                .values()
                .any(|finding| finding.is_pending_check() && fix.sequences.contains(&finding.seq)),
            "submit policy_checks before delivering a fix for the same sequence"
        );
        ensure!(
            fix.policy_findings
                .iter()
                .all(|id| self.open.get(id).is_some_and(|finding| {
                    finding.is_pending_fix() && finding.assigned_to(fix)
                })),
            "fix must reference pending policy findings assigned to its group and sequences"
        );
        ensure!(
            self.open
                .values()
                .filter(|finding| finding.is_pending_fix() && finding.assigned_to(fix))
                .all(|finding| finding.covered_by(fix)),
            "fix must list all assigned policy finding IDs for its sequences"
        );
        Ok(())
    }

    pub(super) fn register_candidate(&mut self, commit: &str) {
        for finding in self
            .open
            .values_mut()
            .filter(|finding| finding.is_pending_fix())
        {
            finding.candidate = Some(commit.to_owned());
        }
    }

    /// An accepted repair already present on the canonical branch can be
    /// verified at the current failure while lookahead work stays open.
    pub(super) fn pin_canonical_repairs<'a>(
        &mut self,
        root: &Path,
        previous: &str,
        head: &str,
        seq: u64,
        fixes: impl Iterator<Item = &'a Fix>,
    ) -> Result<()> {
        for fix in
            fixes.filter(|fix| fix.sequences.contains(&seq) && !fix.policy_findings.is_empty())
        {
            if !is_ancestor(root, &fix.commit, head)? || is_ancestor(root, &fix.commit, previous)? {
                continue;
            }
            for id in &fix.policy_findings {
                if let Some(finding) = self.open.get_mut(id)
                    && finding.seq == seq
                    && finding.is_pending_fix()
                    && finding.covered_by(fix)
                {
                    finding.candidate = Some(fix.commit.clone());
                }
            }
        }
        Ok(())
    }
}

impl Workflow {
    pub fn has_policy_findings(&self) -> bool {
        !self.policy_findings.is_empty()
    }

    pub fn policy_decided(&self, strategy: &str) -> bool {
        self.policy_findings
            .open
            .get(strategy)
            .is_some_and(|finding| {
                !matches!(finding.disposition, PolicyDisposition::Approved { .. })
            })
    }

    pub fn record_policy_findings(
        &mut self,
        root: &Path,
        base: &str,
        attempt: &E2eEventSessionResult,
        findings: Vec<PolicyFinding>,
    ) -> Result<()> {
        for mut finding in findings {
            let owners = self.owners.read()?;
            let mut owner = if let Some(owner) = finding
                .owner
                .take()
                .or_else(|| owners.get(&finding.seq.to_string()).cloned())
            {
                owner
            } else {
                traffic_e2e::session::failed_event_owner(
                    root,
                    &attempt.recording_root,
                    finding.seq,
                )?
                .and_then(|owner| {
                    Some(Ownership {
                        seq: finding.seq,
                        scope: owner.scope,
                        group: owner.group?,
                    })
                })
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "supply an API or job owner for Source sequence {}",
                        finding.seq
                    )
                })?
            };
            owner.resolve_api(root)?;
            api_catalog::validate_group(&owner.group)?;
            validate_scope(&owner.scope)?;
            ensure!(
                owners
                    .get(&owner.seq.to_string())
                    .is_none_or(|prior| prior == &owner),
                "reviewed policy decision must use the existing owner for Source sequence {}",
                owner.seq
            );
            self.enqueue_policy_work(&owner, base)?;
            finding.owner = Some(owner);
            if matches!(finding.disposition, PolicyDisposition::EngineGap { .. }) {
                finding.engine_revision = Some(
                    attempt
                        .engine_revision
                        .clone()
                        .unwrap_or_else(|| build_info::ENGINE_FINGERPRINT.to_owned()),
                );
            }
            finding.observation = Some(Observation::new(attempt, finding.seq, finding.is_timer()));
            self.policy_findings.checked_findings.remove(&finding.id);
            self.policy_findings
                .open
                .insert(finding.id.clone(), finding);
        }
        self.policy_findings.checked_attempt = Some(attempt.attempt_id.clone());
        Ok(())
    }

    fn enqueue_policy_work(&mut self, owner: &Ownership, base: &str) -> Result<()> {
        // Reopen even if an ordinary comparison previously confirmed the event.
        // Keep the window bounds and the other confirmations intact.
        if let Some(window) = self.window.as_mut() {
            window.resolve_ownership(owner.seq);
            if let Some(coverage) = window.coverage.as_mut() {
                coverage.reopen_if_required(owner.seq);
            }
        }
        self.owners
            .edit()?
            .insert(owner.seq.to_string(), owner.clone());
        self.groups.reopen(
            &owner.group,
            WorkItem {
                scope: owner.scope.clone(),
                sequences: [owner.seq].into(),
                apis: Vec::new(),
            },
            base,
        );
        Ok(())
    }

    pub fn policy_findings_need_check(&self, attempt: &E2eEventSessionResult) -> bool {
        self.has_policy_findings()
            && self.policy_findings.checked_attempt.as_deref() != Some(&attempt.attempt_id)
    }

    pub fn check_policy_findings(
        &mut self,
        root: &Path,
        base: &str,
        attempt: &E2eEventSessionResult,
        previous: Option<&E2eEventSessionIdentity>,
    ) -> Result<bool> {
        if !self.policy_findings_need_check(attempt) {
            return Ok(false);
        }
        let trace = ReviewTrace::finalized(root, attempt)?;
        if trace.is_none()
            && !self
                .policy_findings
                .open
                .values()
                .any(PolicyFinding::is_timer)
        {
            return Ok(false);
        }
        let observed = trace
            .as_ref()
            .map(ReviewTrace::observations)
            .transpose()?
            .unwrap_or_default();
        let corrected = if attempt.target_commit.as_deref() == Some(base)
            && attempt.target_inputs.is_some()
            && let Some(previous) = previous
        {
            self.changed_request_policy_findings(root, &attempt.recording_root, previous, base)?
        } else {
            BTreeSet::new()
        };
        let mut verified = Vec::new();
        let mut reopen = Vec::new();
        let mut candidates = BTreeMap::new();
        for (id, finding) in &mut self.policy_findings.open {
            let reached = attempt
                .events
                .last_sequence
                .is_some_and(|seq| seq >= finding.seq);
            let changed = match &finding.disposition {
                PolicyDisposition::Approved { .. } => continue,
                PolicyDisposition::TargetDefect { .. } => {
                    if let Some(fix) = &finding.timer_plan_fix {
                        fix.exercised_by(attempt)
                    } else {
                        match (&finding.candidate, &attempt.target_commit) {
                            (Some(commit), Some(actual)) if commit == actual => true,
                            (Some(commit), Some(actual)) => {
                                if let Some(&contains) = candidates.get(commit) {
                                    contains
                                } else {
                                    let contains = is_ancestor(root, commit, actual)?;
                                    candidates.insert(commit.clone(), contains);
                                    contains
                                }
                            }
                            _ => false,
                        }
                    }
                }
                PolicyDisposition::EngineGap { .. } => {
                    finding.implementer_checked
                        && (corrected.contains(id)
                            || attempt.engine_revision.as_ref().is_some_and(|revision| {
                                Some(revision) != finding.engine_revision.as_ref()
                            }))
                }
            };
            let timer = finding.is_timer();
            let (sample, complete_evidence) = if timer {
                // A timer repair is verified by crossing its original failure frontier.
                let failed_at = attempt
                    .events
                    .failure
                    .as_ref()
                    .and_then(|failure| failure.pointer("/expected/sequence"))
                    .and_then(Value::as_u64)
                    .or_else(|| {
                        finding.timer_plan_fix.as_ref().and_then(|_| {
                            attempt.events.expected.as_ref()?.get("sequence")?.as_u64()
                        })
                    });
                (failed_at.filter(|seq| *seq == finding.seq), true)
            } else if let Some(trace) = &trace {
                (
                    observed.get(id).map(|s| s.unwrap_or(finding.seq)),
                    !trace.truncated,
                )
            } else {
                continue;
            };
            // Reusable inference keys can be shared by different queries.
            // A reached query with an explicit exact contract independently
            // proves the old mismatch even if another query still infers here.
            if changed
                && reached
                && complete_evidence
                && sample.is_some_and(|seq| seq != finding.seq)
                && (corrected.contains(id)
                    || finding.verified_by_reviewed_request(root, base, attempt)?)
            {
                verified.push(id.clone());
                continue;
            }
            if let Some(seq) = sample {
                finding.observation = Some(Observation::new(attempt, seq, timer));
                if changed && (reached || timer) {
                    if matches!(finding.disposition, PolicyDisposition::TargetDefect { .. })
                        && let Some(owner) = &finding.owner
                    {
                        finding.candidate = None;
                        finding.timer_plan_fix = None;
                        reopen.push(owner.clone());
                    } else {
                        finding.engine_revision.clone_from(&attempt.engine_revision);
                    }
                }
            } else if reached && changed && complete_evidence {
                verified.push(id.clone());
            }
        }
        if !corrected.is_empty()
            && let (Some(previous), Some(through)) = (previous, attempt.events.last_sequence)
        {
            self.verify_request_policy_frontier(previous, through, &verified, &corrected);
        }
        for id in verified {
            self.policy_findings.open.remove(&id);
        }
        for owner in reopen {
            self.enqueue_policy_work(&owner, base)?;
        }
        self.policy_findings.checked_attempt = Some(attempt.attempt_id.clone());
        Ok(true)
    }

    pub fn policy_repairs_pending(&self) -> bool {
        self.policy_findings
            .open
            .values()
            .any(PolicyFinding::is_pending_fix)
    }

    pub fn policy_checks_pending(&self) -> bool {
        self.policy_findings
            .open
            .values()
            .any(PolicyFinding::is_pending_check)
    }

    pub(super) fn complete_policy_checks(
        &mut self,
        group: &str,
        assignment_id: uuid::Uuid,
        findings: BTreeSet<String>,
        checks: &[String],
        failed_sequence: Option<u64>,
    ) -> Result<()> {
        super::validate_checks(checks)?;
        ensure!(
            !findings.is_empty(),
            "provide the policy finding IDs checked by the implementer"
        );
        let mut sequences = BTreeSet::new();
        for id in findings.difference(&self.policy_findings.checked_findings) {
            let finding = self
                .policy_findings
                .open
                .get(id)
                .ok_or_else(|| anyhow::anyhow!("unknown policy finding {id}"))?;
            ensure!(
                finding.is_pending_check()
                    && finding
                        .owner
                        .as_ref()
                        .is_some_and(|owner| owner.group == group),
                "policy check must cover a pending finding assigned to {group}"
            );
            sequences.insert(finding.seq);
        }
        if sequences.is_empty() {
            return Ok(());
        }
        self.groups
            .validate_delivery_sequences(group, assignment_id, &sequences)?;
        let corrected_frontier = failed_sequence.filter(|&seq| {
            self.timer_review
                .as_ref()
                .is_some_and(|review| review.corrected_frontier(seq))
                && findings.iter().any(|id| {
                    self.policy_findings.open.get(id).is_some_and(|finding| {
                        finding.seq == seq
                            && finding.is_timer()
                            && matches!(finding.disposition, PolicyDisposition::Approved { .. })
                    })
                })
        });
        for id in findings {
            if let Some(finding) = self.policy_findings.open.get_mut(&id) {
                if matches!(finding.disposition, PolicyDisposition::Approved { .. }) {
                    self.policy_findings.open.remove(&id);
                } else {
                    finding.implementer_checked = true;
                }
            }
            self.policy_findings.checked_findings.insert(id);
        }
        if let Some(seq) = corrected_frontier
            && let Some(coverage) = self
                .window
                .as_mut()
                .and_then(|window| window.coverage.as_mut())
        {
            coverage.mark_applied([seq]);
            self.groups.consume_lookahead(group, &[seq].into());
        }
        let pending = self.policy_findings.pending_sequences();
        sequences.retain(|seq| Some(*seq) != failed_sequence && !pending.contains(seq));
        let window_sequences = self
            .window
            .as_ref()
            .and_then(|window| window.coverage.as_ref())
            .map(|coverage| coverage.required_subset(&sequences))
            .unwrap_or_default();
        if !window_sequences.is_empty() {
            self.confirm(super::Confirmation {
                group: group.to_owned(),
                assignment_id,
                sequences: window_sequences.clone(),
                format: super::FormatConclusion::Matches,
            })?;
        }
        let external_sequences = sequences.difference(&window_sequences).copied().collect();
        self.groups.consume_lookahead(group, &external_sequences);
        Ok(())
    }

    pub fn policy_engine_revision_blocker(&self) -> Option<Value> {
        let finding = self
            .policy_findings
            .open
            .values()
            .find(|finding| finding.needs_engine_update())?;
        Some(json!({
            "kind": "engine_update_required",
            "summary": "Resolve the reviewed engine gap and install the updated Replay engine.",
            "details": {
                "reason": "policy_engine_gap", "seq": finding.seq, "finding_id": finding.id,
                "reported_engine_revision": finding.engine_revision
            }
        }))
    }

    pub fn policy_engine_retry_needed(&self, attempt: &E2eEventSessionResult) -> bool {
        attempt.engine_revision.as_deref() != Some(build_info::ENGINE_FINGERPRINT)
            && self
                .policy_findings
                .open
                .values()
                .any(|finding| finding.engine_revision.is_some())
    }

    pub(super) fn policy_findings_summary(&self) -> Option<Value> {
        let findings = &self.policy_findings.open;
        let first = findings.values().map(|finding| finding.seq).min()?;
        Some(json!({
            "count": findings.len(),
            "first_seq": first,
            "target_repairs_pending": findings.values().filter(|finding| finding.is_pending_fix()).count(),
            "implementer_checks_pending": findings.values().filter(|finding| finding.is_pending_check()).count(),
            "engine_gaps": findings.values().filter(|finding| finding.engine_revision.is_some()).count()
        }))
    }

    pub(super) fn policy_findings_detail(&self) -> Value {
        json!(self.policy_findings.open.values().collect::<Vec<_>>())
    }
}
