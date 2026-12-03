//! Representative Source Case selection using the complete sealed API inventory.
use std::{collections::BTreeSet, path::Path};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use traffic_recording_store::session;

use super::RecordedApi;

#[derive(Debug, Serialize, Deserialize)]
pub struct ApiCase {
    pub api: String,
    pub case_pattern: String,
    pub group: String,
    pub request_seq: u64,
    pub sequences: BTreeSet<u64>,
}

pub fn representative_api_cases(
    recording: &Path,
    inventory: &[RecordedApi],
) -> Result<Vec<ApiCase>> {
    let requests = inventory.iter().map(|api| api.first_seq).collect();
    let mut cases = session::primary_case_sequences(recording, &requests)?;
    inventory
        .iter()
        .map(|api| {
            Ok(ApiCase {
                api: api.api.clone(),
                case_pattern: api
                    .case_pattern
                    .clone()
                    .context("API Case requires a grouped route")?,
                group: api
                    .group
                    .clone()
                    .context("API Case requires an implementation group")?,
                request_seq: api.first_seq,
                sequences: cases
                    .remove(&api.first_seq)
                    .context("missing representative Source Case")?,
            })
        })
        .collect()
}
