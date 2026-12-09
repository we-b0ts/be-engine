//! Lifecycle of an application wait on the sealed Source timeline.

use serde::{Deserialize, Serialize};

use super::RequestObservation;

pub const SOURCE_TIMER_SOCKET_ENV: &str = "TRAFFIC_E2E_SOURCE_TIMER_SOCKET";
pub const SOURCE_TIMER_KIND: &str = "source_timer";
pub const MAX_SOURCE_TIMER_FRAME_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceTimerEvent {
    pub context: RequestObservation,
    pub site: String,
    pub stream: String,
    pub occurrence: u64,
    pub transition: TimerTransition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimerTransition {
    Register,
    Wake,
    Cancel,
}

impl SourceTimerEvent {
    pub fn is_valid(&self) -> bool {
        let valid_name = |name: &str| {
            !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control)
        };
        valid_name(&self.site)
            && valid_name(&self.stream)
            && self.occurrence != 0
            && !self.context.task_id.is_nil()
            && !self.context.operation_id.is_nil()
            && match self.context.scope {
                super::RequestScope::Case { case_id } => !case_id.is_nil(),
                super::RequestScope::Process => true,
            }
    }
}
