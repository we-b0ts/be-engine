//! Admit and verify retries when a reviewed request selector resolves inference.

use std::{collections::BTreeSet, path::Path, process::Command};

use anyhow::{Result, ensure};
use traffic_e2e::{
    build_info,
    config::reviewed_requests::{self, RequestPolicies, RequestPolicy},
    e2e_run::E2eEventSessionIdentity,
    execution_identity, session,
};

use super::{PolicyFinding, Workflow, is_ancestor};

impl PolicyFinding {
    pub(super) fn needs_engine_update(&self) -> bool {
        self.engine_revision.as_deref() == Some(build_info::ENGINE_FINGERPRINT)
    }
}

impl Workflow {
    pub fn can_retry_request_policy(
        &self,
        root: &Path,
        recording: &Path,
        previous: &E2eEventSessionIdentity,
        candidate: &str,
        frontier: Option<u64>,
    ) -> Result<bool> {
        let corrected =
            self.changed_request_policy_findings(root, recording, previous, candidate)?;
        let findings = &self.policy_findings.open;
        Ok(corrected
            .iter()
            .any(|id| frontier.is_none_or(|seq| self.finding_precedes_gap(&findings[id], seq)))
            && findings
                .values()
                .all(|finding| !finding.needs_engine_update() || corrected.contains(&finding.id)))
    }

    pub(super) fn changed_request_policy_findings(
        &self,
        root: &Path,
        recording: &Path,
        previous: &E2eEventSessionIdentity,
        candidate: &str,
    ) -> Result<BTreeSet<String>> {
        let Some(commit) = previous
            .target_commit
            .as_deref()
            .filter(|old| *old != candidate)
        else {
            return Ok(BTreeSet::new());
        };
        let mut findings =
            self.policy_findings
                .open
                .values()
                .filter(|finding| {
                    finding.implementer_checked
                        && finding.is_mysql_request_gap()
                        && finding.observation.as_ref().is_some_and(|observation| {
                            observation.attempt_id == previous.attempt_id
                        })
                })
                .peekable();
        if findings.peek().is_none()
            || !execution_identity::reviewed_policy_only_between(root, commit, candidate)?
            || !is_ancestor(root, commit, candidate)?
        {
            return Ok(BTreeSet::new());
        }
        let before = policies_at(root, commit)?;
        let after = policies_at(root, candidate)?;
        let mut corrected = BTreeSet::new();
        for finding in findings {
            let request = session::dependency(recording, finding.seq)?;
            if exact_mysql_selectors(&before, &request) == 0
                && exact_mysql_selectors(&after, &request) == 1
            {
                corrected.insert(finding.id.clone());
            }
        }
        Ok(corrected)
    }

    pub(super) fn verify_request_policy_frontier(
        &mut self,
        previous: &E2eEventSessionIdentity,
        through: u64,
        verified: &[String],
        corrected: &BTreeSet<String>,
    ) {
        let Some(failure) = self.failure.as_ref().filter(|failure| {
            failure.seq <= through && previous.attempt_id.parse() == Ok(failure.attempt_id)
        }) else {
            return;
        };
        let seq = failure.seq;
        if !verified.iter().any(|id| {
            corrected.contains(id) && self.finding_precedes_gap(&self.policy_findings.open[id], seq)
        }) {
            return;
        }
        let Some(gap) = self.groups.gap_for_sequence(seq) else {
            return;
        };
        let group = gap.group.clone();
        self.groups.dismiss_gap(&group, seq);
        self.groups.consume_lookahead(&group, &[seq].into());
        if let Some(coverage) = self
            .window
            .as_mut()
            .and_then(|window| window.coverage.as_mut())
        {
            coverage.mark_applied([seq]);
        }
    }

    fn finding_precedes_gap(&self, finding: &PolicyFinding, seq: u64) -> bool {
        finding.seq <= seq
            && finding.owner.as_ref().is_some_and(|owner| {
                self.groups
                    .gap_for_sequence(seq)
                    .is_some_and(|gap| gap.group == owner.group)
            })
    }
}

fn exact_mysql_selectors(policies: &RequestPolicies, request: &serde_json::Value) -> usize {
    policies
        .values()
        .filter(|policy| {
            matches!(policy, RequestPolicy::MysqlQuery { .. })
                && policy.validate_example(request).is_ok()
        })
        .count()
}

fn policies_at(root: &Path, commit: &str) -> Result<RequestPolicies> {
    let path = execution_identity::REVIEWED_POLICY_PATH;
    let entry = Command::new("git")
        .current_dir(root)
        .args(["ls-tree", "--format=%(objectname)", commit, "--", path])
        .output()?;
    ensure!(
        entry.status.success(),
        "cannot inspect reviewed policy at {commit}"
    );
    let object = std::str::from_utf8(&entry.stdout)?.trim();
    if object.is_empty() {
        return Ok(RequestPolicies::new());
    }
    let content = Command::new("git")
        .current_dir(root)
        .args(["cat-file", "blob", object])
        .output()?;
    ensure!(
        content.status.success(),
        "cannot read reviewed policy at {commit}"
    );
    reviewed_requests::decode(&content.stdout)
}
