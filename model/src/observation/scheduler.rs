//! Framework-independent jobs ordered on the same timeline as dependency I/O.
use super::{RequestObservation, RequestScope};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const FRAME_LIMIT: usize = 1024 * 1024;
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulerEvent {
    pub context: RequestObservation,
    pub name: String,
    pub action: Action,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Trigger {
    Interval {
        interval_ms: u64,
    },
    Cron {
        expression: String,
        timezone: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Register {
        trigger: Trigger,
        payload: Value,
    },
    Submit {
        id: String,
        attempt: u32,
        periodic: bool,
        delay_ms: u64,
        payload: Value,
    },
    Start {
        id: String,
        attempt: u32,
        backlog: bool,
        payload: Value,
    },
    Finish {
        id: String,
        attempt: u32,
        status: Outcome,
        result: Value,
    },
    Revoke {
        id: String,
        attempt: u32,
        #[serde(default)]
        backlog: bool,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Success,
    Failure,
    Retry,
    Cancelled,
}
impl SchedulerEvent {
    pub fn valid(&self) -> bool {
        let text = |s: &str| !s.is_empty() && s.len() <= 512 && !s.chars().any(char::is_control);
        text(&self.name)
            && !self.context.task_id.is_nil()
            && !self.context.operation_id.is_nil()
            && !matches!(self.context.scope,RequestScope::Case{case_id} if case_id.is_nil())
            && match &self.action {
                Action::Register { trigger, .. } => {
                    self.context.scope == RequestScope::Process
                        && match trigger {
                            Trigger::Interval { interval_ms } => *interval_ms > 0,
                            Trigger::Cron {
                                expression,
                                timezone,
                            } => text(expression) && text(timezone),
                        }
                }
                Action::Submit { id, .. }
                | Action::Start { id, .. }
                | Action::Finish { id, .. }
                | Action::Revoke { id, .. } => text(id),
            }
    }
}
