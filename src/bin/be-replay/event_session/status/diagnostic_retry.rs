//! Replay admission after an implementer verifies a previously stalled prefix.

use anyhow::Result;
use serde_json::{Value, json};
use traffic_e2e::{E2eEventSessionResult, E2eEventSessionState, execution_identity};

use super::{Repository, Round};

pub(crate) const ADVANCE_REASON: &str = "diagnostic_prefix_verified";

pub(super) fn action(
    repo: &Repository,
    round: &Round,
    failed: &E2eEventSessionResult,
    seq: u64,
) -> Result<Option<Value>> {
    let workflow = &round.workflow;
    if !workflow.diagnostic_retry_ready(failed, seq, &repo.head, || {
        Ok((
            execution_identity::session_timer_plan_fingerprint(&repo.root, &round.recording_id)?,
            execution_identity::repository_fingerprint(&repo.root)?,
        ))
    })? || !workflow.verified_prefix_retry_covers_batch(failed, Some(seq))
        || workflow.has_candidate(failed)
        || workflow.policy_repairs_pending()
    {
        return Ok(None);
    }
    let action = workflow.policy_engine_revision_blocker().unwrap_or_else(|| json!({
        "kind": "advance_required", "command": ["run"],
        "summary": "Retry the formal Replay after a diagnostic run crossed the failed sequence.",
        "details": {"reason": ADVANCE_REASON, "seq": seq, "target_commit": repo.head}
    }));
    Ok(Some(workflow.prioritize_worker_action(
        action,
        E2eEventSessionState::Failed,
    )))
}
