//! Execution evidence attached by the engine when accepting a gap receipt.
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use traffic_e2e::E2eEventSessionResult;
use uuid::Uuid;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Gap {
    pub group: String,
    #[serde(with = "uuid::serde::simple")]
    pub assignment_id: Uuid,
    pub sequences: BTreeSet<u64>,
    pub evidence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<GapAttempt>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct GapAttempt {
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timer_plan_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_inputs: Option<String>,
}

impl From<&E2eEventSessionResult> for GapAttempt {
    fn from(attempt: &E2eEventSessionResult) -> Self {
        Self {
            id: attempt.attempt_id.clone(),
            timer_plan_fingerprint: attempt.timer_plan_fingerprint.clone(),
            target_commit: attempt.target_commit.clone(),
            target_inputs: attempt.target_inputs.clone(),
        }
    }
}

impl Gap {
    pub(in crate::handoff) fn was_observed_on(&self, attempt: &E2eEventSessionResult) -> bool {
        self.attempt
            .as_ref()
            .is_some_and(|reported| reported.id == attempt.attempt_id)
            && self
                .engine_revision
                .as_ref()
                .zip(attempt.engine_revision.as_ref())
                .is_some_and(|(reported, current)| reported == current)
    }

    pub(super) fn can_verify_with(&self, retry: &E2eEventSessionResult) -> bool {
        let updated_engine = self
            .engine_revision
            .as_ref()
            .zip(retry.engine_revision.as_ref())
            .is_some_and(|(reported, current)| reported != current);
        // Older receipts only identify the engine. An attempt-bound receipt
        // also distinguishes a run without a timer plan from an unknown plan.
        updated_engine
            || self.attempt.as_ref().is_some_and(|reported| {
                reported.id != retry.attempt_id
                    && (reported.timer_plan_fingerprint != retry.timer_plan_fingerprint
                        || reported.target_commit.is_some()
                            && reported.target_commit == retry.target_commit
                            && reported
                                .target_inputs
                                .as_ref()
                                .zip(retry.target_inputs.as_ref())
                                .is_some_and(|(before, after)| before != after))
            })
    }
}
