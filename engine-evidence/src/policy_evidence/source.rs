//! Authenticated references into immutable semantic recordings. Native owners
//! reconstruct their exact envelopes; this layer never normalizes their values.
use super::*;
use crate::policy::Protocol;
use serde_json::Value;

pub use traffic_recording_store::source::SourceRecord;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct SourcePayload {
    pub record: SourceRecord,
    pub protocol: Protocol,
    pub surface: Surface,
}

impl SourcePayload {
    pub(super) fn read(&self, context: &Path) -> Result<Vec<u8>> {
        let bytes = self.record.read()?;
        let event: Value = serde_json::from_slice(&bytes)?;
        let protocol = serde_json::to_value(self.protocol)?;
        crate::protocols::default_providers()
            .evidence()
            .source_payload(
                protocol
                    .as_str()
                    .context("Source protocol identity is invalid")?,
                &event,
                self.surface.dependency_side()?,
                &crate::request_headers::SourceSecrets::new(context),
            )?
            .context("Source protocol has no registered payload projection")
    }
}

pub(super) fn identity(metadata: &SourceIdentity, protocol: Protocol) -> Result<String> {
    Ok(serde_json::to_string(&(metadata, protocol))?)
}

/// A single semantic file may supply thousands of observations. Locations
/// differ, but all rows referring to the same file and scoped view must agree
/// on both identity stamps. Keep one index per such pair for fresh stat checks.
pub(super) struct RecordIndex(Vec<usize>);

impl RecordIndex {
    pub(super) fn new(graph: &ObservationGraph) -> Result<Self> {
        use std::collections::{BTreeMap, btree_map::Entry};
        let mut stamps = BTreeMap::new();
        let mut records = Vec::new();
        for (index, blob) in graph.blobs.iter().enumerate() {
            let Some(payload) = &blob.source else {
                continue;
            };
            let record = &payload.record;
            let paths = (&record.path, record.view.as_ref().map(|(path, _)| path));
            let identity = (&record.stamp, record.view.as_ref().map(|(_, stamp)| stamp));
            match stamps.entry(paths) {
                Entry::Vacant(entry) => {
                    entry.insert(identity);
                    records.push(index);
                }
                Entry::Occupied(entry) => ensure!(
                    entry.get() == &identity,
                    "conflicting stamps for referenced Source evidence"
                ),
            }
        }
        Ok(Self(records))
    }

    pub(super) fn validate(&self, graph: &ObservationGraph) -> Result<()> {
        for index in &self.0 {
            graph
                .blobs
                .get(*index)
                .and_then(|blob| blob.source.as_ref())
                .context("missing Source reference")?
                .record
                .validate()?;
        }
        Ok(())
    }
}
