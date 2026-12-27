//! Value-free differences observed at actual Source positions in one Replay.
//! A finding is a failed assertion. It carries no authority to consume an
//! exchange, infer an identity or advance another event.
mod journal;
mod page;
mod reader;

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

pub use journal::Journal;
pub use page::Page;
pub use reader::Rows;

const MAX_ROWS: usize = 16_384;
const MAX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ROW_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub first_sequence: u64,
    /// Confirmed observations. A response limit records one additional
    /// difference and stops enumerating that response.
    pub count: usize,
    #[serde(default)]
    pub limited_responses: usize,
    /// Complete JSONL records covered by this progress publication.
    pub retained: usize,
    pub bytes: u64,
    pub evidence: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub sequence: u64,
    #[serde(flatten)]
    pub finding: Finding,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Finding {
    ResponseOptional(OptionalDifference),
    ResponseBody {
        pointer: String,
        change: BodyChange,
    },
    /// At least one more difference occurred beyond this response's budget.
    ResponseLimit,
    ResponseHeader {
        header: String,
    },
    DependencyHeader {
        header: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        target_observation_id: Option<Uuid>,
    },
    /// A location exceeded the row budget. Keep the owning event actionable.
    LocationOmitted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionalDifference {
    pub pointer: String,
    pub source: OptionalState,
    pub target: OptionalState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyChange {
    Value,
    Type,
    Missing,
    Unexpected,
    ArrayLength,
    ArrayOrder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionalState {
    Missing,
    Null,
    EmptyString,
    EmptyArray,
}

#[cfg(test)]
mod tests;
