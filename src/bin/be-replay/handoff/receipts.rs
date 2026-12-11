//! Documents accepted by the coordinator report command.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use uuid::Uuid;

use super::{
    DispatchState, FormatConclusion, coordinator,
    groups::{Fix, ImplementerUpdate},
    lookahead::{self, Claim},
    replay_retry::RetryReport,
};

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Receipt {
    PreFinal(crate::event_session::pre_final::Delivery),
    SetupResolved {
        attempt_id: Uuid,
        target_commit: String,
    },
    TaskDispatch {
        task_id: String,
        agent_handle: String,
        state: DispatchState,
    },
    TaskStatus {
        task_id: String,
        agent_handle: String,
        state: coordinator::AgentState,
        artifact: Option<String>,
    },
    AssignmentNotified {
        group: String,
        assignment_id: Uuid,
        agent_handle: String,
        revision: Uuid,
    },
    Implementers {
        workers: Vec<ImplementerUpdate>,
    },
    #[serde(rename = "sequence_ownership", alias = "claim")]
    Claim(Claim),
    OwnershipDispute(lookahead::OwnershipDispute),
    OwnershipRejected {
        group: String,
        assignment_id: Uuid,
        attempt_id: Uuid,
        seq: u64,
        evidence: String,
    },
    Confirmed {
        group: String,
        assignment_id: Uuid,
        sequences: BTreeSet<u64>,
        format: FormatConclusion,
        #[serde(default)]
        request_matching: BTreeMap<String, ReviewedRequest>,
    },
    Fixes {
        fixes: Vec<Fix>,
    },
    PolicyChecks {
        group: String,
        assignment_id: Uuid,
        findings: BTreeSet<String>,
        checks: Vec<String>,
    },
    TimerPlanFix {
        group: String,
        assignment_id: Uuid,
        attempt_id: Uuid,
        finding_id: String,
        checks: Vec<String>,
    },
    ReplayRetry(RetryReport),
    Review {
        group: String,
        assignment_id: Uuid,
        sequences: BTreeSet<u64>,
        checks: Vec<String>,
        #[serde(default)]
        confirms_apis: bool,
    },
    EngineGap {
        group: String,
        assignment_id: Uuid,
        sequences: BTreeSet<u64>,
        evidence: String,
    },
    Candidate {
        task_id: String,
        agent_handle: String,
        attempt_id: Uuid,
        commit: String,
        included_fixes: BTreeSet<String>,
        #[serde(default)]
        included_rule_plans: BTreeSet<String>,
        #[serde(default)]
        checks: Vec<String>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReviewedRequest {
    pub seq: u64,
    pub policy: traffic_e2e::config::reviewed_requests::RequestPolicy,
}

impl Receipt {
    pub fn case_deliveries(&self) -> Vec<(&str, Uuid, &BTreeSet<u64>)> {
        match self {
            Self::Confirmed {
                group,
                assignment_id,
                sequences,
                ..
            }
            | Self::Review {
                group,
                assignment_id,
                sequences,
                ..
            }
            | Self::EngineGap {
                group,
                assignment_id,
                sequences,
                ..
            } => vec![(group, *assignment_id, sequences)],
            Self::Fixes { fixes } => fixes
                .iter()
                .map(|fix| (fix.group.as_str(), fix.assignment_id, &fix.sequences))
                .collect(),
            _ => Vec::new(),
        }
    }

    pub fn is_candidate(&self) -> bool {
        matches!(self, Self::Candidate { .. })
    }
}
