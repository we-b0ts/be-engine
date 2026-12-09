//! Representative Source Case selection using the complete sealed API inventory.
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use traffic_recording_store::session;

use super::{DispatchWindow, RecordedApi};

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

/// Choose a complete Case for each API that has one wholly inside the window.
pub fn complete_window_api_cases(
    recording: &Path,
    window: &DispatchWindow,
    needed: &BTreeSet<&str>,
) -> Result<BTreeMap<String, (u64, BTreeSet<u64>)>> {
    let candidates = window
        .apis
        .iter()
        .filter(|api| needed.contains(api.api.as_str()));
    let requests = candidates
        .clone()
        .flat_map(|api| api.sequences.iter().copied())
        .collect();
    let mut cases = session::primary_case_sequences(recording, &requests)?;
    let mut selected = BTreeMap::new();
    for api in candidates {
        let complete = api.sequences.iter().find_map(|request| {
            let events = cases.remove(request)?;
            events
                .iter()
                .all(|seq| window.matches.contains_key(seq))
                .then_some((*request, events))
        });
        if let Some(case) = complete {
            selected.insert(api.api.clone(), case);
        }
    }
    Ok(selected)
}
