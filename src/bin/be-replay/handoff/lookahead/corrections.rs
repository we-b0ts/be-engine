//! Reopen disputed lookahead exchanges for independent Source ownership analysis.
use super::*;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnershipDispute {
    pub(crate) attempt_id: Uuid,
    assignment_id: Uuid,
    group: String,
    sequences: BTreeSet<u64>,
    evidence: String,
}

impl OwnershipDispute {
    pub(super) fn covers(&self, window: &Window, seq: u64) -> bool {
        window
            .exchanges
            .get(&seq)
            .is_some_and(|anchor| self.sequences.contains(anchor))
    }
}

impl Workflow {
    pub(crate) fn ownership_disputes(&self) -> Option<Value> {
        let window = self.window.as_ref()?;
        (!window.disputes.is_empty()).then(|| json!(window.disputes))
    }

    pub(in crate::handoff) fn dispute(&mut self, dispute: OwnershipDispute) -> Result<()> {
        let failure = self.failure.as_ref().context("no failed attempt")?;
        ensure!(
            failure.attempt_id == dispute.attempt_id,
            "stale failed attempt"
        );
        let window = self.window.as_mut().context("no active ownership window")?;
        ensure!(
            !dispute.sequences.is_empty() && !dispute.evidence.trim().is_empty(),
            "identify the disputed exchange requests and their Source evidence"
        );
        if window.disputes.contains(&dispute) {
            return Ok(());
        }
        ensure!(
            self.candidate
                .as_ref()
                .is_none_or(|c| c.attempt_id != dispute.attempt_id),
            "candidate already published for this attempt"
        );
        let coverage = window
            .coverage
            .as_mut()
            .context("missing window coverage")?;
        for anchor in &dispute.sequences {
            ensure!(
                window.exchanges.get(anchor) == Some(anchor)
                    && !window.requests.contains_key(anchor),
                "seq {anchor} must be a dependency request in this window"
            );
            ensure!(
                self.owners
                    .get(&anchor.to_string())
                    .is_some_and(|o| o.group == dispute.group),
                "seq {anchor} does not have the reported ownership decision"
            );
            ensure!(
                coverage.confirmed_by(&dispute.group, dispute.assignment_id, *anchor)
                    || self
                        .groups
                        .gap_for_sequence(*anchor)
                        .is_some_and(|gap| gap.group == dispute.group
                            && gap.assignment_id == dispute.assignment_id)
                    || self
                        .groups
                        .validate_delivery_sequences(
                            &dispute.group,
                            dispute.assignment_id,
                            &[*anchor].into()
                        )
                        .is_ok(),
                "dispute must identify the assignment that owns or confirmed seq {anchor}"
            );
        }
        let affected: BTreeSet<_> = window
            .exchanges
            .iter()
            .filter_map(|(&seq, anchor)| dispute.sequences.contains(anchor).then_some(seq))
            .collect();
        ensure!(
            !affected.contains(&failure.seq),
            "use ownership_rejected for the failed frontier before disputing lookahead requests"
        );
        ensure!(
            affected.iter().all(|s| self
                .owners
                .get(&s.to_string())
                .is_some_and(|o| o.group == dispute.group)),
            "exchange has a different owner among its linked frames"
        );
        ensure!(
            self.groups
                .ready_fixes()
                .all(|fix| fix.sequences.is_disjoint(&affected))
                && self
                    .rule_plans
                    .pending()
                    .all(|plan| plan.sequences().is_disjoint(&affected))
                && affected.iter().all(|s| !coverage.is_applied(*s)
                    && self
                        .groups
                        .gap_for_sequence(*s)
                        .is_none_or(|gap| gap.group == dispute.group)),
            "disputed exchange already has a repair, applied result or another group’s gap"
        );
        self.policy_findings.require_finding_delivery(&affected)?;

        self.groups.withdraw_lookahead(&dispute.group, &affected);
        for &seq in &affected {
            coverage.reopen(seq);
            self.groups.dismiss_gap(&dispute.group, seq);
            self.owners.remove(&seq.to_string());
            let kind = if dispute.sequences.contains(&seq) {
                WindowMatchKind::DependencyRequest
            } else {
                WindowMatchKind::DependencyOutput
            };
            window.unmatched.insert(seq, kind);
        }
        window.proofs.retain_mut(|proof| {
            proof.sequences.retain(|s| !affected.contains(s));
            !proof.sequences.is_empty()
        });
        window.disputes.push(dispute);
        window.registration = None;
        Ok(())
    }
}
