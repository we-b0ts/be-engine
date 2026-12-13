//! Named task admission shared by the Recorder and Replay.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::RequestScope;

pub const MAX_PATH_BYTES: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedTask {
    pub scope: RequestScope,
    pub task_id: Uuid,
    pub path: String,
}

impl NamedTask {
    pub fn validate(&self) -> Result<()> {
        ensure!(!self.task_id.is_nil(), "named task requires a task ID");
        if let RequestScope::Case { case_id } = self.scope {
            ensure!(!case_id.is_nil(), "named task requires a valid Case ID");
        }
        ensure!(
            self.path.len() <= MAX_PATH_BYTES
                && self.path.split('/').all(|segment| {
                    !matches!(segment, "" | "." | "..")
                        && segment.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric()
                                || matches!(byte, b'.' | b'_' | b'-' | b':')
                        })
                }),
            "invalid Replay task path"
        );
        Ok(())
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub version: u16,
    pub task: NamedTask,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum Acknowledgement {
    Registered,
}
