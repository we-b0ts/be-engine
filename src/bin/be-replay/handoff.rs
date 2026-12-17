//! Persist Replay handoffs by recording, and admit candidates that address the current failure.
#[cfg(test)]
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::{borrow::Cow, collections::BTreeSet};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(test)]
use traffic_e2e::session;
use traffic_e2e::{
    E2eEventSessionResult, build_info,
    config::api_catalog::{self, ApiCatalog},
    event_work::{ApiConfirmation, ApiGrouping},
    session::RecordedApi,
};
use uuid::Uuid;

mod api_backlog;
mod api_cases;
mod api_grouping;
mod confirmation;
pub(crate) mod coordinator;
mod coordinator_status;
mod delegation;
mod groups;
pub(crate) mod guidance;
mod lookahead;
mod ownership;
mod policy_findings;
mod receipts;
mod replay_retry;
pub(crate) mod rule_plans;
mod sequences;
#[cfg(test)]
mod tests;

pub(super) use api_backlog::ApiBacklog;
pub(super) use api_grouping::CatalogUpdate;
use confirmation::{Confirmation, FormatConclusion};
pub(super) use coordinator_status::AssignmentDetail;
pub(super) use delegation::{DispatchState, Registration, Task};
pub(crate) use groups::RunningWorkers;
use groups::{Fix, Gap, Groups, WorkItem};
pub(super) use lookahead::WindowFinding;
use lookahead::{Window, api_scope_path};
use ownership::Owners;
use policy_findings::PolicyFindings;
pub(crate) use policy_findings::{PolicyDisposition, PolicyFinding, PolicyOwner};
pub(super) use receipts::Receipt;
use replay_retry::ReplayRetry;
use rule_plans::RulePlans;
pub(super) use sequences::read_receipt;
pub(crate) use sequences::read_sequence_file;

const DEFAULT_IMPLEMENTERS: usize = 16;

/// Identifies a candidate integrated before there is a Replay attempt.
#[derive(Debug, Serialize, Deserialize)]
struct Preflight {
    id: Uuid,
    base: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Workflow {
    #[serde(default)]
    pub(crate) coordinator: coordinator::Coordinator,
    groups: Groups,
    max_implementers: usize,
    window: Option<Window>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preflight: Option<Preflight>,
    #[serde(skip_serializing_if = "Option::is_none")]
    api_cases: Option<api_cases::ApiCases>,
    failure: Option<Failure>,
    owners: Owners,
    candidate: Option<Candidate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    replay_retry: Option<ReplayRetry>,
    #[serde(skip_serializing_if = "RulePlans::is_empty")]
    rule_plans: RulePlans,
    #[serde(skip_serializing_if = "Option::is_none")]
    task_registration: Option<Registration>,
    #[serde(skip_serializing_if = "PolicyFindings::is_empty")]
    policy_findings: PolicyFindings,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) timer_review: Option<crate::event_session::timer_review::Checkpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) pre_final: Option<crate::event_session::pre_final::Review>,
}

impl Default for Workflow {
    fn default() -> Self {
        Self {
            coordinator: Default::default(),
            groups: Groups::default(),
            max_implementers: DEFAULT_IMPLEMENTERS,
            window: None,
            preflight: None,
            api_cases: None,
            failure: None,
            owners: Owners::default(),
            candidate: None,
            replay_retry: None,
            rule_plans: RulePlans::default(),
            task_registration: None,
            policy_findings: PolicyFindings::default(),
            timer_review: None,
            pre_final: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Failure {
    attempt_id: Uuid,
    seq: u64,
    #[serde(default)]
    triage_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ownership_rejection: Option<OwnershipRejection>,
}

#[derive(Debug, Serialize, Deserialize)]
struct OwnershipRejection {
    previous_owner: Ownership,
    assignment_id: Uuid,
    evidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Ownership {
    pub seq: u64,
    pub scope: String,
    pub group: String,
}

impl Ownership {
    pub fn resolve_api(&mut self, target: &Path) -> Result<()> {
        let Some(path) = api_scope_path(&self.scope) else {
            return Ok(());
        };
        let catalog = ApiCatalog::load(&target.join(api_catalog::PATH))?.unwrap_or_default();
        let patterns = catalog.case_paths();
        let pattern = catalog
            .routes()
            .contains_key(path)
            .then_some(path)
            .or_else(|| api_catalog::matching_case_pattern(&patterns, path))
            .context("ownership API must match the committed case catalog")?;
        let group = &catalog.routes()[pattern];
        ensure!(self.group == *group, "use the catalog API group {group}");
        self.scope = format!("api:{pattern}");
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub task_id: String,
    pub agent_handle: String,
    pub apis: Option<Vec<ApiGrouping>>,
    pub ownership: Option<Ownership>,
    pub lookahead: Option<Vec<WindowFinding>>,
    pub timer_review: Option<crate::event_session::timer_review::Submission>,
    pub policy_review: Option<crate::event_session::policy_review::ReviewSubmission>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Candidate {
    attempt_id: Uuid,
    commit: String,
    included_fixes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    included_rule_plans: BTreeSet<String>,
    checks: Vec<String>,
}

impl Workflow {
    pub fn task_action(&self, task: &Task) -> Value {
        let mut action = task.action(self.registration(task));
        if task.is_ownership()
            && let Some(rejection) = self
                .failure
                .as_ref()
                .and_then(|failure| failure.ownership_rejection.as_ref())
        {
            let details = &mut action["details"]["task"];
            details["previous_owner"] = serde_json::json!(rejection.previous_owner);
            details["ownership_evidence"] = serde_json::json!(rejection.evidence);
        }
        action
    }

    pub fn require_task_delivery(&self, task: &Task, binding: &Registration) -> Result<()> {
        task.require_delivery(self.registration(task), binding)
    }

    pub fn task_registered(&self, task: &Task) -> bool {
        self.registration(task)
            .is_some_and(|registration| registration.task_id == task.id())
    }

    fn registration(&self, task: &Task) -> Option<&Registration> {
        if task.is_lookahead() {
            self.window.as_ref()?.registration.as_ref()
        } else {
            self.task_registration.as_ref()
        }
    }

    pub fn set_max_implementers(&mut self, max: usize) -> Result<()> {
        traffic_e2e::event_work::validate_max_implementers(max)?;
        self.max_implementers = max;
        Ok(())
    }

    pub fn restore_api_backlog(&self, backlog: &mut ApiBacklog) {
        for api in self.groups.open_apis() {
            backlog.restore_pending(api);
        }
    }

    pub fn refresh_api_work(
        &mut self,
        inventory: &[RecordedApi],
        backlog: &ApiBacklog,
        base: &str,
    ) {
        self.groups.refresh_api_work(inventory, backlog, base);
    }

    pub fn failure_observed(&self, attempt: &E2eEventSessionResult, seq: u64) -> bool {
        self.failure.as_ref().is_some_and(|failure| {
            !failure.triage_only
                && failure.seq == seq
                && attempt_uuid(attempt).ok() == Some(failure.attempt_id)
                && self
                    .window
                    .as_ref()
                    .is_some_and(|window| window.coverage.is_some())
        })
    }

    pub fn active_failure_attempt(&self) -> Option<Uuid> {
        Some(self.failure.as_ref()?.attempt_id)
    }

    #[cfg(test)]
    pub fn observe_failure(
        &mut self,
        target: &Path,
        recording: &Path,
        base: &str,
        attempt: &E2eEventSessionResult,
        seq: u64,
    ) -> Result<()> {
        if self.failure_observed(attempt, seq) {
            return Ok(());
        }
        self.rule_plans.retire_incompatible(target, base)?;
        let attempt_id = attempt_uuid(attempt)?;
        if self
            .window
            .as_ref()
            .is_some_and(|window| window.coverage.is_some() && seq <= window.through_seq)
        {
            let owner = if self.failure_owner(seq)?.is_some() {
                None
            } else {
                session::failed_event_owner(target, recording, seq)?
            };
            self.reuse_window(base, attempt_id, seq, owner)
        } else {
            let window = session::dispatch_window(target, recording, seq, 0)?;
            self.prefer_window_api_cases(recording, &window)?;
            self.observe_window(base, attempt_id, seq, window)
        }
    }

    pub fn set_owner(&mut self, owner: Ownership, base: &str) -> Result<()> {
        ensure!(
            self.failure
                .as_ref()
                .is_some_and(|failure| failure.seq == owner.seq),
            "ownership must describe the current failed sequence"
        );
        api_catalog::validate_group(&owner.group)?;
        validate_scope(&owner.scope)?;
        let key = owner.seq.to_string();
        let owners = self.owners.edit()?;
        if let Some(prior) = owners.get(&key) {
            ensure!(prior == &owner, "this Source sequence already has an owner");
        } else {
            owners.insert(key, owner.clone());
        }
        if self
            .failure
            .as_ref()
            .is_some_and(|failure| !failure.triage_only)
        {
            self.enqueue_owner(&owner, base);
            self.assign_linked(&owner, base)?;
        }
        Ok(())
    }

    fn enqueue_owner(&mut self, owner: &Ownership, base: &str) {
        if !self.failure_was_applied(owner.seq)
            && !self.groups.pending(&owner.group, owner.seq)
            && !self.ready_rule_covers(&owner.group, owner.seq)
            && !self
                .groups
                .ready_fixes()
                .any(|fix| fix.group == owner.group && fix.sequences.contains(&owner.seq))
        {
            self.groups.reopen(
                &owner.group,
                WorkItem {
                    scope: owner.scope.clone(),
                    sequences: [owner.seq].into(),
                    apis: Vec::new(),
                },
                base,
            );
        }
    }

    pub fn active_worktree_slots(&self) -> impl Iterator<Item = usize> + '_ {
        self.groups.active_slots()
    }

    pub fn reserve_worktrees(&mut self, allocate: impl FnMut() -> Result<usize>) -> Result<()> {
        let priority = self
            .failure
            .as_ref()
            .map(|failure| self.owners.find(failure.seq))
            .transpose()?
            .flatten();
        self.groups.reserve(
            self.max_implementers,
            priority.as_ref().map(|owner| owner.group.as_str()),
            allocate,
        )
    }

    pub fn clear_runtime_handles(&mut self) {
        self.coordinator.clear_handles();
        self.groups.clear_worker_handles();
        self.task_registration = None;
        if let Some(window) = self.window.as_mut() {
            window.registration = None;
        }
    }

    pub fn failure_owner(&self, seq: u64) -> Result<Option<Cow<'_, Ownership>>> {
        self.owners.find(seq)
    }

    pub fn ownership_task(&self, run_key: &str, attempt_id: &str, seq: u64) -> Task {
        let rejected_assignment = self
            .failure
            .as_ref()
            .filter(|failure| failure.seq == seq)
            .and_then(|failure| failure.ownership_rejection.as_ref())
            .map(|rejection| rejection.assignment_id);
        Task::ownership(run_key, attempt_id, seq, rejected_assignment)
    }

    pub fn pending_api_work(&self) -> bool {
        self.groups.has_pending_api_work()
    }

    pub fn has_lookahead_work(&self) -> bool {
        self.window.is_some()
            || self
                .groups
                .has_lookahead_work(&self.policy_findings.pending_sequences())
            || self.rule_plans.pending().next().is_some()
    }

    pub fn retire_lookahead_work(&mut self) {
        self.window = None;
        self.groups
            .retire_lookahead_work(&self.policy_findings.pending_sequences());
        self.rule_plans.retire_pending();
    }

    pub fn validate_delivery_sequences(
        &self,
        group: &str,
        id: Uuid,
        sequences: &BTreeSet<u64>,
    ) -> Result<&str> {
        self.groups
            .validate_delivery_sequences(group, id, sequences)
    }

    pub fn consume_rule_sequences(&mut self, group: &str, sequences: &BTreeSet<u64>) {
        self.groups.consume_lookahead(group, sequences);
    }

    pub fn initial_integration(&self, run_key: &str) -> Option<Task> {
        let batch = self.preflight.as_ref()?;
        if !self.pending_case_deliveries().is_empty() {
            return None;
        }
        Some(Task::integration(
            run_key,
            &batch.id.to_string(),
            self.ready_integration(None)?,
            None,
        ))
    }

    pub fn ready_integration(&self, failed: Option<&E2eEventSessionResult>) -> Option<usize> {
        let ready = self.groups.ready_fixes().count() + self.rule_plans.pending().count();
        (ready > 0
            && failed.is_none_or(|attempt| self.window_ready_for_candidate(attempt))
            && !self.policy_checks_pending()
            && self
                .policy_findings
                .uncovered(self.groups.ready_fixes())
                .is_none())
        .then_some(ready)
    }

    pub fn candidate_commit(&self, attempt: &E2eEventSessionResult) -> Option<&str> {
        if self.policy_repairs_pending() || self.policy_checks_pending() {
            return None;
        }
        let commit = self.previous_candidate(attempt)?;
        if self
            .failure
            .as_ref()
            .is_some_and(|failure| Some(failure.attempt_id) == attempt_uuid(attempt).ok())
            && self.window.is_some()
            && (!self.window_ready_for_candidate(attempt) || self.window_changes_ready())
        {
            return None;
        }
        Some(commit)
    }

    pub(super) fn previous_candidate(&self, attempt: &E2eEventSessionResult) -> Option<&str> {
        let id = attempt_uuid(attempt).ok()?;
        self.candidate
            .as_ref()
            .filter(|candidate| candidate.attempt_id == id)
            .map(|candidate| candidate.commit.as_str())
    }

    pub fn has_candidate(&self, attempt: &E2eEventSessionResult) -> bool {
        self.candidate_commit(attempt).is_some()
    }

    pub fn report(
        &mut self,
        root: &Path,
        head: &str,
        attempt: Option<&E2eEventSessionResult>,
        seq: Option<u64>,
        current_task: Option<&Task>,
        receipt: Receipt,
    ) -> Result<Vec<ApiConfirmation>> {
        match receipt {
            Receipt::PreFinal(delivery) => {
                let task = current_task.filter(|task| task.is_pre_final());
                let review = self
                    .pre_final
                    .as_ref()
                    .context("run review check for the pre-final task")?;
                if review.accepted(&delivery) {
                    return Ok(Vec::new());
                }
                let task = task.context("read status for the current pre-final task")?;
                self.require_task_delivery(task, &delivery.binding())?;
                let review = self.pre_final.as_mut().expect("pre-final review loaded");
                review.accept(root, head, &delivery)?;
                self.task_registration = None;
                Ok(Vec::new())
            }
            Receipt::SetupResolved {
                attempt_id,
                target_commit,
            } => {
                ensure!(
                    attempt.is_some_and(|a| attempt_uuid(a).ok() == Some(attempt_id))
                        && target_commit == head,
                    "setup resolution must match the failed attempt and current Target commit"
                );
                self.coordinator.resolve_setup(attempt_id, target_commit);
                Ok(Vec::new())
            }
            Receipt::TaskDispatch {
                task_id,
                agent_handle,
                state,
            } => {
                let task = current_task
                    .context("no delegated task is currently required; inspect status")?;
                let registration = if task.is_lookahead() {
                    &mut self
                        .window
                        .as_mut()
                        .context("no active assignment batch")?
                        .registration
                } else {
                    &mut self.task_registration
                };
                let existing = registration.as_ref()
                    == Some(&Registration {
                        task_id: task_id.clone(),
                        agent_handle: agent_handle.clone(),
                    });
                task.register(
                    registration,
                    Registration {
                        task_id: task_id.clone(),
                        agent_handle: agent_handle.clone(),
                    },
                    state,
                )?;
                if !existing || matches!(state, DispatchState::Exited) {
                    self.coordinator.dispatched(task_id, agent_handle, state);
                }
                Ok(Vec::new())
            }
            Receipt::TaskStatus {
                task_id,
                agent_handle,
                state,
                artifact,
            } => {
                let task = current_task.context("no matching delegated task")?;
                let binding = Registration {
                    task_id,
                    agent_handle,
                };
                self.require_task_delivery(task, &binding)?;
                self.coordinator.observed(&binding, state, artifact)?;
                Ok(Vec::new())
            }
            Receipt::AssignmentNotified {
                group,
                assignment_id,
                agent_handle,
                revision,
            } => {
                self.groups
                    .notified(&group, assignment_id, &agent_handle, revision)?;
                Ok(Vec::new())
            }
            Receipt::Implementers { workers } => {
                let exited: Vec<_> = workers
                    .iter()
                    .filter_map(|worker| worker.exited_group().map(str::to_owned))
                    .collect();
                self.groups.update_implementers(workers)?;
                for group in exited {
                    let planned = self
                        .rule_plans
                        .pending()
                        .filter(|plan| plan.group() == group)
                        .flat_map(|plan| plan.sequences().iter().copied())
                        .collect();
                    self.groups.consume_lookahead(&group, &planned);
                }
                Ok(Vec::new())
            }
            Receipt::Claim(claim) => {
                self.claim(claim, head)?;
                Ok(Vec::new())
            }
            Receipt::OwnershipDispute(dispute) => {
                ensure!(
                    seq.is_some()
                        && attempt
                            .is_some_and(|a| attempt_uuid(a).ok() == Some(dispute.attempt_id)),
                    "ownership dispute requires the current failed attempt"
                );
                self.dispute(dispute)?;
                Ok(Vec::new())
            }
            Receipt::OwnershipRejected {
                group,
                assignment_id,
                attempt_id,
                seq: rejected_seq,
                evidence,
            } => {
                ensure!(
                    seq == Some(rejected_seq),
                    "reject ownership of the current failed sequence"
                );
                self.reject_ownership(&group, assignment_id, attempt_id, rejected_seq, evidence)?;
                Ok(Vec::new())
            }
            Receipt::Confirmed {
                group,
                assignment_id,
                sequences,
                format,
                ..
            } => {
                self.policy_findings.require_finding_delivery(&sequences)?;
                self.confirm(Confirmation {
                    group,
                    assignment_id,
                    sequences,
                    format,
                })?;
                Ok(Vec::new())
            }
            Receipt::Fixes { fixes } => {
                for fix in &fixes {
                    if !self.groups.accepted(fix) {
                        self.policy_findings.validate_fix(fix)?;
                    }
                }
                self.groups.accept_fixes(root, fixes)?;
                if let Some(previous) = attempt.and_then(|attempt| attempt.target_commit.as_deref())
                    && let Some(seq) = seq
                {
                    self.policy_findings.pin_canonical_repairs(
                        root,
                        previous,
                        head,
                        seq,
                        self.groups.ready_fixes(),
                    )?;
                }
                Ok(Vec::new())
            }
            Receipt::PolicyChecks {
                group,
                assignment_id,
                findings,
                checks,
            } => {
                self.complete_policy_checks(&group, assignment_id, findings, &checks, seq)?;
                Ok(Vec::new())
            }
            Receipt::TimerPlanFix {
                group,
                assignment_id,
                attempt_id,
                finding_id,
                checks,
            } => {
                let attempt = attempt.context("report a timer plan fix for a finished Replay")?;
                ensure!(
                    self.failure_observed(attempt, seq.context("missing failed sequence")?)
                        && attempt_uuid(attempt)? == attempt_id,
                    "timer plan fix must belong to the current failed attempt"
                );
                validate_checks(&checks)?;
                self.accept_timer_plan_fix(
                    root,
                    attempt,
                    &group,
                    assignment_id,
                    &finding_id,
                    checks,
                )?;
                Ok(Vec::new())
            }
            Receipt::ReplayRetry(delivery) => {
                let attempt = attempt.context("report a retry for a finished Replay")?;
                let seq = seq.context("diagnostic retry requires a failed Source sequence")?;
                self.accept_replay_retry(root, attempt, seq, delivery)?;
                Ok(Vec::new())
            }
            Receipt::Review {
                group,
                assignment_id,
                sequences,
                checks,
                confirms_apis,
            } => {
                self.policy_findings.require_finding_delivery(&sequences)?;
                ensure!(
                    seq.is_none_or(|seq| !sequences.contains(&seq)),
                    "the current failed sequence requires a repair or an engine gap"
                );
                self.require_confirmed_review(&sequences)?;
                self.groups.review(
                    &group,
                    assignment_id,
                    sequences,
                    checks,
                    confirms_apis.then_some(root),
                )
            }
            Receipt::EngineGap {
                group,
                assignment_id,
                sequences,
                evidence,
            } => {
                self.policy_findings.require_finding_delivery(&sequences)?;
                let release = self
                    .case_batch_active()
                    .then(|| (group.clone(), sequences.clone()));
                self.groups.accept_gap(Gap {
                    group,
                    assignment_id,
                    sequences,
                    evidence,
                    attempt: attempt.map(Into::into),
                    engine_revision: Some(
                        attempt
                            .and_then(|attempt| attempt.engine_revision.clone())
                            .unwrap_or_else(|| build_info::ENGINE_FINGERPRINT.to_owned()),
                    ),
                })?;
                if let Some((group, sequences)) = release {
                    self.groups.withdraw_lookahead(&group, &sequences);
                }
                Ok(Vec::new())
            }
            Receipt::Candidate {
                task_id,
                agent_handle,
                attempt_id,
                commit,
                included_fixes,
                included_rule_plans,
                checks,
            } => {
                let candidate = Candidate {
                    attempt_id,
                    commit,
                    included_fixes,
                    included_rule_plans,
                    checks,
                };
                let binding = Registration {
                    task_id,
                    agent_handle,
                };
                if let Some(attempt) = attempt {
                    let task = Task::integration(
                        &attempt.run_key,
                        &attempt.attempt_id,
                        self.groups.ready_fixes().count() + self.rule_plans.pending().count(),
                        seq,
                    );
                    self.require_task_delivery(&task, &binding)?;
                    return self.accept_candidate(root, head, attempt, seq, candidate);
                }
                let batch = self.preflight.as_ref().context("no initial Case review")?;
                ensure!(
                    batch.id == attempt_id && candidate.commit == head,
                    "stale initial integration"
                );
                if self.candidate.as_ref() == Some(&candidate) {
                    return Ok(Vec::new());
                }
                self.require_task_delivery(
                    current_task.context("no initial integration task")?,
                    &binding,
                )?;
                self.require_case_fixes(&candidate)?;
                let base = batch.base.clone();
                self.integrate(root, head, &base, candidate)
            }
        }
    }

    /// A build produced no business evidence. Reuse the original integration
    /// receipt only for a reviewed descendant with identical deliveries.
    /// The caller still runs normal report validation before persisting.
    pub fn repair_build_candidate(
        &mut self,
        root: &Path,
        failed: &E2eEventSessionResult,
        receipt: &Receipt,
    ) -> Result<()> {
        let Receipt::Candidate {
            attempt_id,
            commit,
            included_fixes,
            included_rule_plans,
            checks,
            ..
        } = receipt
        else {
            return Ok(());
        };
        let Some(previous) = self.candidate.as_mut() else {
            return Ok(());
        };
        if previous.commit == *commit || previous.attempt_id != *attempt_id {
            return Ok(());
        }
        ensure!(
            failed.failed_before_playback()
                && failed.phase == traffic_e2e::E2eEventSessionPhase::Building
                && failed.target_commit.as_ref() == Some(&previous.commit)
                && previous.included_fixes == *included_fixes
                && previous.included_rule_plans == *included_rule_plans
                && previous.checks == *checks
                && is_ancestor(root, &previous.commit, commit)?,
            "build repair must advance the failed candidate with identical deliveries"
        );
        previous.commit.clone_from(commit);
        self.policy_findings.register_candidate(commit);
        Ok(())
    }

    fn accept_candidate(
        &mut self,
        root: &Path,
        head: &str,
        attempt: &E2eEventSessionResult,
        seq: Option<u64>,
        candidate: Candidate,
    ) -> Result<Vec<ApiConfirmation>> {
        ensure!(
            candidate.attempt_id == attempt_uuid(attempt)?,
            "candidate refers to a stale attempt"
        );
        ensure!(
            candidate.commit == head,
            "candidate commit must be the current branch HEAD"
        );
        if self.candidate.as_ref() == Some(&candidate) {
            return Ok(Vec::new());
        }
        ensure!(
            !self.has_candidate(attempt),
            "a candidate is already registered for this attempt"
        );
        if seq.is_some() {
            self.require_window_candidate(&candidate, attempt)?;
        }
        let previous = self
            .previous_candidate(attempt)
            .or(attempt.target_commit.as_deref())
            .context("attempt lacks Target identity")?
            .to_owned();
        self.integrate(root, head, &previous, candidate)
    }

    fn integrate(
        &mut self,
        root: &Path,
        head: &str,
        previous: &str,
        candidate: Candidate,
    ) -> Result<Vec<ApiConfirmation>> {
        if !candidate.checks.is_empty() {
            validate_checks(&candidate.checks)?;
        }
        ensure!(
            previous != head && is_ancestor(root, previous, head)?,
            "candidate must advance the Target revision {previous}"
        );
        let ready: Vec<_> = self
            .groups
            .ready_fixes()
            .filter(|fix| candidate.included_fixes.contains(&fix.commit))
            .collect();
        ensure!(
            ready
                .iter()
                .map(|fix| &fix.commit)
                .collect::<BTreeSet<_>>()
                .len()
                == candidate.included_fixes.len(),
            "candidate includes an unaccepted or already integrated delivery"
        );
        ensure!(
            !ready.is_empty() || !candidate.included_rule_plans.is_empty(),
            "candidate must include an accepted delivery"
        );
        if let Some(seq) = self.policy_findings.uncovered(ready.iter().copied()) {
            anyhow::bail!(
                "candidate must include the reviewed Target repair for Source sequence {seq}"
            );
        }
        ensure!(
            !self.policy_checks_pending(),
            "complete the assigned policy_checks before publishing a candidate"
        );
        if !candidate.included_rule_plans.is_empty() {
            let policy = self
                .rule_plans
                .render(root, previous, &candidate.included_rule_plans)?;
            ensure!(
                rule_plans::committed_policy(root, head, &policy.path)? == policy.rendered,
                "candidate policy does not match the selected Session rule plans"
            );
        }
        api_grouping::validate_committed_catalog(
            root,
            self.groups.api_work_for(&candidate.included_fixes),
        )?;
        if let Some(coverage) = self
            .window
            .as_mut()
            .and_then(|window| window.coverage.as_mut())
        {
            coverage.mark_applied(ready.iter().flat_map(|fix| fix.sequences.iter().copied()));
        }
        let completed = self.groups.mark_integrated(&candidate.included_fixes);
        for (group, sequences) in self
            .rule_plans
            .mark_integrated(&candidate.included_rule_plans)
        {
            self.consume_rule_sequences(&group, &sequences);
            if let Some(coverage) = self
                .window
                .as_mut()
                .and_then(|window| window.coverage.as_mut())
            {
                coverage.mark_applied(sequences);
            }
        }
        self.policy_findings.register_candidate(&candidate.commit);
        self.candidate = Some(candidate);
        Ok(completed)
    }
}

fn attempt_uuid(attempt: &E2eEventSessionResult) -> Result<Uuid> {
    Ok(attempt.attempt_id.parse()?)
}

fn validate_scope(scope: &str) -> Result<()> {
    let is_api = api_scope_path(scope).is_some();
    let is_job = scope
        .strip_prefix("job:")
        .is_some_and(|name| !name.is_empty() && !name.contains(char::is_whitespace));
    let is_component = scope
        .strip_prefix("component:")
        .is_some_and(|name| api_catalog::validate_group(name).is_ok());
    ensure!(
        is_api || is_job || is_component || matches!(scope, "startup" | "shutdown"),
        "scope must be api:/case/pattern, job:NAME, component:NAME, startup, or shutdown"
    );
    Ok(())
}

fn validate_checks(checks: &[String]) -> Result<()> {
    ensure!(
        !checks.is_empty() && checks.iter().all(|check| !check.trim().is_empty()),
        "delivery must include its check results"
    );
    Ok(())
}

fn validate_commit(root: &Path, commit: &str) -> Result<()> {
    ensure!(
        super::round::is_full_commit_id(commit),
        "delivery requires a full Git commit ID"
    );
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["cat-file", "-t", commit])
        .output()
        .context("read delivered Git object")?;
    ensure!(
        output.status.success() && output.stdout == b"commit\n",
        "unknown delivery commit {commit}"
    );
    Ok(())
}

pub(crate) fn is_ancestor(root: &Path, base: &str, commit: &str) -> Result<bool> {
    Ok(Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["merge-base", "--is-ancestor", base, commit])
        .status()
        .context("compare delivery and base commits")?
        .success())
}
