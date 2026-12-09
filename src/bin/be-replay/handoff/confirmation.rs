//! Whole-window confirmation and candidate coverage.

use std::{borrow::Cow, collections::BTreeSet};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use traffic_e2e::{E2eEventSessionResult, build_info::ENGINE_FINGERPRINT};

use super::{Candidate, Window, Workflow, attempt_uuid};

// Stored confirmations omit obsolete receipt fields when saved again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Confirmation {
    pub group: String,
    pub assignment_id: Uuid,
    pub sequences: BTreeSet<u64>,
    pub format: FormatConclusion,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FormatConclusion {
    Matches,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct WindowCoverage {
    required: BTreeSet<u64>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    applied: BTreeSet<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    confirmations: Vec<Confirmation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unconfirmed: Option<BTreeSet<u64>>,
}

impl WindowCoverage {
    pub fn new(required: BTreeSet<u64>) -> Self {
        Self {
            unconfirmed: Some(required.clone()),
            required,
            applied: BTreeSet::new(),
            confirmations: Vec::new(),
        }
    }

    pub(super) fn require(&mut self, sequences: &BTreeSet<u64>) {
        if let Some(pending) = &mut self.unconfirmed {
            pending.extend(sequences.difference(&self.required).copied());
        }
        self.required.extend(sequences);
    }

    pub(super) fn retire(&mut self, sequences: &BTreeSet<u64>) {
        self.required.retain(|seq| !sequences.contains(seq));
        if let Some(pending) = &mut self.unconfirmed {
            pending.retain(|seq| !sequences.contains(seq));
        }
        self.applied.retain(|seq| !sequences.contains(seq));
        self.confirmations.retain_mut(|row| {
            row.sequences.retain(|seq| !sequences.contains(seq));
            !row.sequences.is_empty()
        });
    }

    pub(super) fn carry(&mut self, prior: &Self, sequences: &BTreeSet<u64>) {
        self.mark_applied(prior.applied.intersection(sequences).copied());
        for receipt in &prior.confirmations {
            let covered: BTreeSet<_> = receipt.sequences.intersection(sequences).copied().collect();
            if !covered.is_empty() {
                self.record_confirmation(Confirmation {
                    sequences: covered,
                    ..receipt.clone()
                });
            }
        }
    }

    pub fn mark_applied(&mut self, sequences: impl IntoIterator<Item = u64>) {
        for seq in sequences
            .into_iter()
            .filter(|seq| self.required.contains(seq))
        {
            self.applied.insert(seq);
            if let Some(pending) = &mut self.unconfirmed {
                pending.remove(&seq);
            }
        }
    }

    pub fn is_applied(&self, seq: u64) -> bool {
        self.applied.contains(&seq)
    }

    pub fn required_subset(&self, sequences: &BTreeSet<u64>) -> BTreeSet<u64> {
        self.required.intersection(sequences).copied().collect()
    }

    pub fn mark_replayed_failures(&mut self, through: u64, is_unassigned: impl Fn(u64) -> bool) {
        let replayed: Vec<_> = self
            .required
            .range(..=through)
            .copied()
            .filter(|&seq| is_unassigned(seq))
            .collect();
        self.mark_applied(replayed);
    }

    pub fn reopen(&mut self, seq: u64) {
        self.required.insert(seq);
        self.applied.remove(&seq);
        if let Some(pending) = &mut self.unconfirmed {
            pending.insert(seq);
        }
        self.confirmations.retain_mut(|confirmation| {
            confirmation.sequences.remove(&seq);
            !confirmation.sequences.is_empty()
        });
    }

    pub fn reopen_if_required(&mut self, seq: u64) {
        if self.required.contains(&seq) {
            self.reopen(seq);
        }
    }

    pub(super) fn confirmed_assignment(&self, group: &str, id: Uuid) -> bool {
        self.confirmations
            .iter()
            .any(|c| c.group == group && c.assignment_id == id)
    }

    pub(super) fn confirmed_by(&self, group: &str, id: Uuid, seq: u64) -> bool {
        self.confirmations
            .iter()
            .any(|c| c.group == group && c.assignment_id == id && c.sequences.contains(&seq))
    }

    pub(super) fn confirmed_for_group(&self, group: &str, seq: u64) -> bool {
        self.confirmations
            .iter()
            .any(|c| c.group == group && c.sequences.contains(&seq))
    }

    pub(super) fn acknowledged(&self, seq: u64) -> bool {
        if let Some(pending) = &self.unconfirmed {
            return self.required.contains(&seq) && !pending.contains(&seq);
        }
        self.is_applied(seq)
            || self
                .confirmations
                .iter()
                .any(|row| row.sequences.contains(&seq))
    }

    fn record_confirmation(&mut self, receipt: Confirmation) {
        if let Some(pending) = &mut self.unconfirmed {
            for seq in &receipt.sequences {
                pending.remove(seq);
            }
        }
        self.confirmations.push(receipt);
    }

    pub(super) fn index_confirmations(&mut self) {
        if self.unconfirmed.is_none() {
            self.unconfirmed = Some(self.legacy_pending());
        }
    }

    fn legacy_pending(&self) -> BTreeSet<u64> {
        let covered: BTreeSet<_> = self
            .applied
            .iter()
            .chain(self.confirmations.iter().flat_map(|row| &row.sequences))
            .copied()
            .collect();
        self.required.difference(&covered).copied().collect()
    }

    fn remaining(&self, delivered: BTreeSet<u64>) -> Cow<'_, BTreeSet<u64>> {
        let pending = self
            .unconfirmed
            .as_ref()
            .map_or_else(|| Cow::Owned(self.legacy_pending()), Cow::Borrowed);
        if delivered.is_empty() {
            return pending;
        }
        Cow::Owned(pending.difference(&delivered).copied().collect())
    }
}

impl Workflow {
    pub(super) fn confirm(&mut self, receipt: Confirmation) -> Result<()> {
        let coverage = self
            .window
            .as_mut()
            .and_then(|window| window.coverage.as_mut())
            .context("there is no active confirmation window; inspect status")?;
        if coverage.confirmations.contains(&receipt) {
            return Ok(());
        }
        ensure!(
            receipt.sequences.is_subset(&coverage.required),
            "confirmation includes a sequence outside the active window and representative Cases"
        );
        self.groups.validate_delivery_sequences(
            &receipt.group,
            receipt.assignment_id,
            &receipt.sequences,
        )?;
        self.groups
            .consume_lookahead(&receipt.group, &receipt.sequences);
        coverage.record_confirmation(receipt);
        Ok(())
    }

    pub(super) fn require_confirmed_review(&self, sequences: &BTreeSet<u64>) -> Result<()> {
        if let Some(coverage) = self
            .window
            .as_ref()
            .and_then(|window| window.coverage.as_ref())
        {
            ensure!(
                sequences
                    .intersection(&coverage.required)
                    .all(|&seq| coverage.acknowledged(seq)),
                "submit a confirmed receipt for active window sequences"
            );
        }
        Ok(())
    }

    pub(super) fn pending_confirmation(&self) -> Option<Cow<'_, BTreeSet<u64>>> {
        let coverage = self.window.as_ref()?.coverage.as_ref()?;
        Some(
            coverage.remaining(
                self.groups
                    .ready_fixes()
                    .flat_map(|fix| &fix.sequences)
                    .chain(self.rule_plans.pending().flat_map(|plan| plan.sequences()))
                    .copied()
                    .collect(),
            ),
        )
    }

    #[cfg(test)]
    pub fn window_ready(&self) -> bool {
        self.pending_confirmation()
            .is_some_and(|pending| pending.is_empty())
    }

    pub fn frontier_retry_covers_batch(
        &self,
        attempt: &E2eEventSessionResult,
        frontier: Option<u64>,
    ) -> bool {
        self.retry_covers_batch(frontier, |window, frontier, seq| {
            self.defer_gap(window, attempt, frontier, seq)
        })
    }

    pub fn verified_prefix_retry_covers_batch(
        &self,
        attempt: &E2eEventSessionResult,
        frontier: Option<u64>,
    ) -> bool {
        self.retry_covers_batch(frontier, |window, frontier, seq| {
            // Reverify the prefix before requiring confirmations for later
            // events. Their coverage stays pending.
            seq > frontier || self.defer_gap(window, attempt, frontier, seq)
        })
    }

    pub fn engine_retry_covers_prefix_regression(
        &self,
        attempt: &E2eEventSessionResult,
        seq: u64,
    ) -> bool {
        self.window
            .as_ref()
            .is_some_and(|window| seq < window.from_seq)
            && self.verified_prefix_retry_covers_batch(attempt, Some(seq))
    }

    fn retry_covers_batch(
        &self,
        frontier: Option<u64>,
        defer: impl Fn(&Window, u64, u64) -> bool,
    ) -> bool {
        !self.policy_checks_pending()
            && !self.window_changes_ready()
            && self
                .window
                .as_ref()
                .zip(self.pending_confirmation())
                .is_none_or(|(window, pending)| {
                    pending.iter().all(|&seq| {
                        frontier
                            .is_some_and(|frontier| seq == frontier || defer(window, frontier, seq))
                    })
                })
    }

    pub(super) fn window_ready_for_candidate(&self, attempt: &E2eEventSessionResult) -> bool {
        let Some((window, pending)) = self.window.as_ref().zip(self.pending_confirmation()) else {
            return false;
        };
        if pending.is_empty() {
            return true;
        }
        let Some(failure) = &self.failure else {
            return false;
        };
        attempt_uuid(attempt).ok() == Some(failure.attempt_id)
            && pending
                .iter()
                .all(|&seq| self.defer_gap(window, attempt, failure.seq, seq))
    }

    fn defer_gap(
        &self,
        window: &Window,
        attempt: &E2eEventSessionResult,
        frontier: u64,
        seq: u64,
    ) -> bool {
        let attempted = attempt.engine_revision.as_deref();
        // A retry that stops early leaves later gaps untested on the installed engine.
        seq != frontier
            && !window.is_unowned(seq)
            && (seq > frontier || attempted.is_some_and(|revision| revision != ENGINE_FINGERPRINT))
            && self.groups.gap_for_sequence(seq).is_some_and(|gap| {
                gap.engine_revision
                    .as_deref()
                    .or(attempted)
                    .is_some_and(|revision| revision != ENGINE_FINGERPRINT)
            })
    }

    pub fn reported_frontier_gap(
        &self,
        attempt: &traffic_e2e::E2eEventSessionResult,
        seq: u64,
    ) -> bool {
        self.failure_observed(attempt, seq) && self.groups.gap_for_sequence(seq).is_some()
    }

    pub fn reported_gap_on_attempt(&self, attempt: &E2eEventSessionResult, seq: u64) -> bool {
        self.groups
            .gap_for_sequence(seq)
            .is_some_and(|gap| gap.was_observed_on(attempt))
    }

    pub fn engine_retry_pending_gaps(
        &self,
        attempt: &traffic_e2e::E2eEventSessionResult,
        engine_revision: &str,
        needs_frontier_evidence: bool,
    ) -> Result<Option<usize>> {
        let (Some(failure), Some(window), Some(pending)) = (
            self.failure.as_ref(),
            self.window.as_ref(),
            self.pending_confirmation(),
        ) else {
            return Ok(None);
        };
        if attempt_uuid(attempt).ok() != Some(failure.attempt_id) || self.window_changes_ready() {
            return Ok(None);
        }
        let has_older_gap = |seq| {
            !window.is_unowned(seq)
                && self.groups.gap_for_sequence(seq).is_some_and(|gap| {
                    // The failed attempt owns the frontier evidence, including
                    // receipts written by a CLI upgraded after that attempt.
                    let failed_revision = (seq == failure.seq)
                        .then_some(attempt.engine_revision.as_deref())
                        .flatten();
                    failed_revision
                        .or(gap.engine_revision.as_deref())
                        .or(attempt.engine_revision.as_deref())
                        .is_some_and(|reported| reported != engine_revision)
                })
        };
        // A frontier gap can be replayed only once every other pending event
        // in the batch has an eligible gap of its own.
        let evidence_only_frontier = needs_frontier_evidence
            && pending.contains(&failure.seq)
            && !has_older_gap(failure.seq);
        let frontier_has_gap = has_older_gap(failure.seq);
        let mut count = usize::from(!pending.contains(&failure.seq) && frontier_has_gap);
        for &seq in pending.iter() {
            if has_older_gap(seq) {
                count += 1;
                continue;
            }
            // An unassigned failure outside this window is closed by replay
            // reaching it. Keep it pending while we verify the earlier gap.
            let replayed_later = frontier_has_gap
                && seq > failure.seq
                && !window.has_window_sequence(seq)
                && !self.owners.read()?.contains_key(&seq.to_string());
            if !(evidence_only_frontier && seq == failure.seq || replayed_later) {
                return Ok(None);
            }
        }
        Ok(Some(count))
    }

    pub fn window_changes_ready(&self) -> bool {
        let Some(coverage) = self
            .window
            .as_ref()
            .and_then(|window| window.coverage.as_ref())
        else {
            return false;
        };
        self.groups
            .ready_fixes()
            .any(|fix| !fix.sequences.is_disjoint(&coverage.required))
            || self
                .rule_plans
                .pending()
                .any(|plan| !plan.sequences().is_disjoint(&coverage.required))
    }

    pub(super) fn failure_was_applied(&self, seq: u64) -> bool {
        self.window
            .as_ref()
            .and_then(|window| window.coverage.as_ref())
            .is_some_and(|coverage| coverage.is_applied(seq))
    }

    pub(super) fn require_window_candidate(
        &self,
        candidate: &Candidate,
        attempt: &traffic_e2e::E2eEventSessionResult,
    ) -> Result<()> {
        let coverage = self
            .window
            .as_ref()
            .and_then(|window| window.coverage.as_ref())
            .context("inspect status to load the confirmation window")?;
        ensure!(
            self.window_ready_for_candidate(attempt),
            "complete all window confirmations before publishing a candidate"
        );
        for fix in self
            .groups
            .ready_fixes()
            .filter(|fix| !fix.sequences.is_disjoint(&coverage.required))
        {
            ensure!(
                candidate.included_fixes.contains(&fix.commit),
                "candidate must include window fix {}",
                fix.commit
            );
        }
        for plan in self
            .rule_plans
            .pending()
            .filter(|plan| !plan.sequences().is_disjoint(&coverage.required))
        {
            ensure!(
                candidate.included_rule_plans.contains(plan.id()),
                "candidate must include window rule plan {}",
                plan.id()
            );
        }
        Ok(())
    }

    pub(super) fn read_window_progress(&self) -> Option<Value> {
        let window = self.window.as_ref()?;
        let coverage = window.coverage.as_ref()?;
        let pending = self.pending_confirmation()?;
        let mut detail = window.handoff();
        if let Some(cases) = self.summarize_api_cases(&pending) {
            detail["api_cases"] = cases;
        }
        detail["required_confirmations"] = json!(
            coverage
                .required
                .iter()
                .filter(|&&seq| window.has_window_sequence(seq))
                .count()
        );
        let window_pending: Vec<_> = pending
            .iter()
            .filter(|&&seq| window.has_window_sequence(seq))
            .collect();
        detail["pending_confirmations"] = json!(window_pending.len());
        if let Some(first) = window_pending.first() {
            detail["first_pending_seq"] = json!(first);
        }
        Some(detail)
    }

    pub(super) fn coverage_blocker(&self) -> Option<Value> {
        let pending = self.pending_confirmation()?;
        let window = self.window.as_ref()?;
        let seq = *pending.first()?;
        if window.is_unresolved(seq) {
            return Some(json!({
                "kind":"setup_required",
                "summary":"Ask the issue analyst to establish ownership for the remaining Source exchanges.",
                "details":{"seq":seq, "reason":"unresolved_window_ownership"}
            }));
        }
        let gap = self.groups.gap_for_sequence(seq)?;
        Some(json!({
            "kind":"engine_update_required",
            "summary":"Follow up on the reported gap and install the engine revision that addresses it.",
            "details":{
                "reason":"reported_engine_gap", "seq":seq, "group":gap.group,
                "reported_engine_revision":gap.engine_revision
            }
        }))
    }
}
