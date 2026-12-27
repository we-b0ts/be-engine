//! Persisted process traffic summaries. Aggregation belongs to Recorder.
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};

pub const SUMMARY_FILENAME: &str = "source-process-traffic-summary.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceProcessTrafficSummary {
    pub version: u8,
    pub source: String,
    pub bootstrap: SourceProcessTrafficScopeSummary,
    pub background: SourceProcessBackgroundSummary,
    pub interpretation: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourceProcessTrafficScopeSummary {
    pub events: u64,
    pub data_interactions: u64,
    pub excluded_events: u64,
    pub unresolved_interactions: u64,
    pub observations: Vec<SourceProcessTrafficObservation>,
    pub omitted_interactions: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceProcessTrafficObservation {
    pub protocol: String,
    pub endpoint: String,
    pub operation: String,
    pub interactions: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourceProcessBackgroundSummary {
    pub events: u64,
    pub data_interactions: u64,
    pub excluded_events: u64,
    pub unresolved_interactions: u64,
    pub rules: Vec<SourceProcessBackgroundRuleSummary>,
    pub omitted_interactions: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceProcessBackgroundRuleSummary {
    pub name: String,
    pub interactions: u64,
    pub bootstrap_interactions: u64,
    pub runtime_interactions: u64,
    pub other_phase_interactions: u64,
    pub unresolved_interactions: u64,
    pub observations: Vec<SourceProcessTrafficObservation>,
    pub omitted_interactions: u64,
    pub truncated: bool,
    #[serde(flatten)]
    pub native: BTreeMap<String, serde_json::Value>,
}

pub fn load(dir: &Path) -> Result<Option<SourceProcessTrafficSummary>> {
    let path = dir.join(SUMMARY_FILENAME);
    match std::fs::read(&path) {
        Ok(payload) => serde_json::from_slice(&payload)
            .with_context(|| format!("invalid source process traffic summary {}", path.display()))
            .map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| {
            format!(
                "failed to read source process traffic summary {}",
                path.display()
            )
        }),
    }
}
