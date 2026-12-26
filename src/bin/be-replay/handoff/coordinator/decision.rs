//! A coordinator either has one operation or waits for a specific cause.
//! Both are visible to cursor watchers. Sequence counters are independent.
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Debug, Serialize)]
pub(crate) enum Decision {
    Action(Value),
    Wait(Waiting),
}

#[derive(Debug, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub(crate) enum Waiting {
    ReplayRunning,
    AwaitingWork,
    AwaitingAgent {
        task_id: String,
        role: String,
        agent_handle: String,
    },
    DeliveryHeld {
        task_id: String,
        role: String,
        agent_handle: String,
    },
}

impl Decision {
    pub(crate) fn worker(worker: Option<Value>) -> Self {
        worker.map_or(Self::Wait(Waiting::AwaitingWork), Self::Action)
    }

    pub(crate) fn during_replay(self) -> Self {
        match self {
            Self::Wait(Waiting::AwaitingWork) => Self::Wait(Waiting::ReplayRunning),
            other => other,
        }
    }

    pub(super) fn receipt(&self) -> Option<(&Value, &Value)> {
        let Self::Action(action) = self else {
            return None;
        };
        Some((&action["task_id"], action["next"].get("receipt")?))
    }
}

#[derive(Serialize)]
struct Watch<'a> {
    #[serde(flatten)]
    reason: &'a Waiting,
    command: [&'a str; 5],
}

pub(crate) struct Publication {
    pub decision: Decision,
    pub cursor: String,
}

impl Publication {
    pub(crate) fn attach(self, view: &mut Value) {
        let Self { decision, cursor } = self;
        view["action"] = match decision {
            Decision::Action(mut action) => {
                if !action["next"]["receipt"].is_null() {
                    action["next"]["receipt"]["action_cursor"] = json!(cursor);
                }
                action
            }
            Decision::Wait(reason) => {
                view["watch"] = json!(Watch {
                    reason: &reason,
                    command: ["status", "--after", &cursor, "--wait", "30s"],
                });
                Value::Null
            }
        };
        view["action_cursor"] = Value::String(cursor);
    }
}
