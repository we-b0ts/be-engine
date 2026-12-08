use std::{fs, path::Path};

use anyhow::Result;
use serde_json::Value;

use super::{WitnessManifest, artifact_path};

/// Keep the authenticated relative artifact reference valid when publishing Replay.
pub fn stage(source_report: &Path, destination_report: &Path) -> Result<()> {
    let report: Value = serde_json::from_slice(&fs::read(source_report)?)?;
    super::hypotheses::stage(source_report, destination_report, &report)?;
    let Some(value) = report.get("policy_witnesses") else {
        return Ok(());
    };
    let manifest: WitnessManifest = serde_json::from_value(value.clone())?;
    if manifest.version == 4 {
        return super::catalog::stage(source_report, destination_report, &manifest);
    }
    if let Some(graph) = &manifest.observations
        && !graph.segments.is_empty()
    {
        return super::storage::stage(source_report, destination_report, &graph.segments);
    }
    let source = artifact_path(source_report, &manifest)?;
    let destination = artifact_path(destination_report, &manifest)?;
    super::storage::stage_file(&source, &destination, None)
}
