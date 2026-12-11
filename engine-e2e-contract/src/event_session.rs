use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct E2eEventSessionOptions {
    pub target_root: PathBuf,
    pub recording_root: PathBuf,
    pub run_key: Option<String>,
    pub expected_target_commit: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct E2eEventSessionProgress {
    pub matched: usize,
    pub total: Option<usize>,
    pub last_sequence: Option<u64>,
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferred_findings: Option<E2eEventSessionDeferredFindings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferred_http_header_findings: Option<E2eEventSessionDeferredFindings>,
}

impl E2eEventSessionProgress {
    pub fn first_deferred_sequence(&self) -> Option<u64> {
        self.deferred_repairs()
            .map(|finding| finding.first_sequence)
            .min()
    }

    pub fn deferred_finding_count(&self) -> usize {
        self.deferred_repairs().map(|finding| finding.count).sum()
    }

    fn deferred_repairs(&self) -> impl Iterator<Item = &E2eEventSessionDeferredFindings> {
        self.deferred_findings
            .iter()
            .chain(self.deferred_http_header_findings.iter())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct E2eEventSessionDeferredFindings {
    pub first_sequence: u64,
    pub count: usize,
    /// Number of complete JSONL records published in `evidence`.
    pub retained: usize,
    pub evidence: PathBuf,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum E2eEventSessionPhase {
    #[default]
    PreparingReplay,
    Building,
    StartingTarget,
    Replaying,
    Finalizing,
    Complete,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct E2eEventSessionApiProgress {
    pub verified: usize,
    pub total: Option<usize>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct E2eEventSessionCaseProgress {
    pub completed: u64,
    pub total: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct E2eEventSessionCounts {
    pub matched: usize,
    pub total: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct E2eEventSessionSequenceProgress {
    pub last_sequence: Option<u64>,
    pub complete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct E2eEventSessionStatusProgress {
    pub phase: E2eEventSessionPhase,
    pub events: E2eEventSessionCounts,
    pub apis: E2eEventSessionApiProgress,
    #[serde(default)]
    pub cases: E2eEventSessionCaseProgress,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eEventSessionResult {
    pub run_key: String,
    pub attempt_id: String,
    pub recording_root: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_inputs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timer_plan_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_image_id: Option<String>,
    pub passed: bool,
    pub events: E2eEventSessionProgress,
    #[serde(default)]
    pub phase: E2eEventSessionPhase,
    #[serde(default)]
    pub apis: E2eEventSessionApiProgress,
    #[serde(default)]
    pub cases: E2eEventSessionCaseProgress,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub progress: PathBuf,
    pub report: PathBuf,
}

impl E2eEventSessionResult {
    pub fn failed_before_playback(&self) -> bool {
        !self.passed
            && matches!(
                self.phase,
                E2eEventSessionPhase::PreparingReplay | E2eEventSessionPhase::Building
            )
            && self.events.matched == 0
            && self.events.last_sequence.is_none()
            && !self.events.complete
            && self.events.failure.is_none()
            && self.events.first_deferred_sequence().is_none()
            && self.target_image_id.is_none()
    }

    pub fn identity(&self) -> E2eEventSessionIdentity {
        E2eEventSessionIdentity {
            attempt_id: self.attempt_id.clone(),
            target_commit: self.target_commit.clone(),
            engine_revision: self.engine_revision.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct E2eEventSessionIdentity {
    pub attempt_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_revision: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum E2eEventSessionState {
    NotStarted,
    Running,
    Interrupted,
    Failed,
    Passed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eEventSessionStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempts: Option<u64>,
    pub state: E2eEventSessionState,
    pub progress: Option<E2eEventSessionStatusProgress>,
    pub attempt: Option<E2eEventSessionResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_events: Option<E2eEventSessionSequenceProgress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_attempt: Option<E2eEventSessionIdentity>,
    /// Retained when setup failed before the preceding attempt exercised the Target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_replay_attempt: Option<E2eEventSessionIdentity>,
}
