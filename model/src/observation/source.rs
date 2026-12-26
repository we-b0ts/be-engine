//! The Source observation socket and both sealed logs use one envelope.
//! Sequence and receipt time are assigned by the recorder, never by the caller.
use super::{
    RequestObservation, generated::Recorded, local_cache::LocalCacheEvent, task::NamedTask,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub const SOURCE_OBSERVATIONS: &str = "source-observations.jsonl";
pub const SOURCE_GENERATED_INPUTS: &str = "source-generated-inputs.jsonl";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Activity,
    Generated,
}

impl Stream {
    pub const ALL: [Self; 2] = [Self::Activity, Self::Generated];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Activity => SOURCE_OBSERVATIONS,
            Self::Generated => SOURCE_GENERATED_INPUTS,
        }
    }
}

pub const MAX_FRAME_BYTES: usize = 4096;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub context: RequestObservation,
    pub kind: Kind,
    pub phase: Phase,
    pub monotonic_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_task_id: Option<uuid::Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cache: Option<LocalCacheEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_value: Option<Recorded>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_path: Option<String>,
}

impl Event {
    pub fn stream(&self) -> Stream {
        match self.kind {
            Kind::GeneratedValue => Stream::Generated,
            _ => Stream::Activity,
        }
    }

    pub fn is_task_start(&self) -> bool {
        matches!((self.kind, self.phase), (Kind::Task, Phase::Start))
    }

    pub fn validate_frame(&self) -> Result<()> {
        ensure!(
            !self.context.task_id.is_nil() && !self.context.operation_id.is_nil(),
            "empty Source observation identity"
        );
        self.validate_task()?;
        self.validate_local_cache()?;
        ensure!(
            matches!(self.kind, Kind::GeneratedValue) == self.generated_value.is_some(),
            "generated_value requires exactly one input"
        );
        if self.generated_value.is_some() {
            ensure!(
                matches!(self.phase, Phase::Complete) && self.parent_task_id.is_none(),
                "generated_value requires phase complete and current task"
            );
        }
        Ok(())
    }

    fn validate_task(&self) -> Result<()> {
        if let Some(path) = &self.task_path {
            ensure!(
                self.is_task_start(),
                "task path must be declared on a Source task start"
            );
            NamedTask {
                scope: self.context.scope,
                task_id: self.context.task_id,
                path: path.clone(),
            }
            .validate()?;
        }
        Ok(())
    }

    fn validate_local_cache(&self) -> Result<()> {
        ensure!(
            matches!(self.kind, Kind::LocalCache) == self.local_cache.is_some(),
            "LocalCache observation payload must be present only on LocalCache events"
        );
        if let Some(event) = &self.local_cache {
            ensure!(
                matches!(self.phase, Phase::Complete),
                "LocalCache observations must be completed operations"
            );
            event.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Task,
    Sleep,
    Wait,
    HttpIn,
    HttpOut,
    LocalCache,
    GeneratedValue,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Start,
    Complete,
    Error,
    Cancel,
    Timeout,
    CancelRequested,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    pub sequence: u64,
    pub received_offset_micros: Option<u64>,
    pub event: Event,
}
