//! Read-only queries and public progress derived from the sealed Source timeline.

use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde_json::Value;
pub use traffic_recording_store::session::primary_case_sequences;
pub use traffic_recording_store::session_summary::recording_end_sequence_for_replay as recording_end_sequence;

pub mod events;
pub use events::{SessionEventPage, SessionEventQuery, events};

mod inputs;
pub use inputs::{InputPage, InputSelection};
pub use traffic_model::observation::generated::diagnosis::Site as GeneratedSite;

mod api_cases;
mod case_dispatch;
pub use api_cases::{ApiCase, complete_window_api_cases, representative_api_cases};
pub use case_dispatch::{
    CaseAssignment, CaseDispatch, GeneratedFailure, GeneratedProblem, case_dispatch,
    generated_failure,
};
mod dispatch_window;
pub use dispatch_window::{
    DispatchWindow, WindowApi, WindowMatch, WindowMatchKind, WindowOwner, dispatch_window,
    failed_event_owner,
};
mod progress;
pub use progress::{
    SESSION_PROGRESS_PATH, SessionApiCounts, SessionProgressPublication, publish_passed_progress,
    session_progress_publication,
};
mod request_lookup;
pub use request_lookup::{ApiRequest, case_sequences, first_api_request};
mod recorded_apis;
pub use recorded_apis::{RecordedApi, recorded_apis};

/// Return the recorded non-probe primary request count from the sealed summary.
pub fn recording_case_total(root: &Path) -> Result<u64> {
    traffic_recording_store::session_summary::read_for_replay(root)?
        .routes
        .iter()
        .try_fold(0_u64, |total, route| {
            total
                .checked_add(route.requests)
                .context("recorded case count overflow")
        })
}

/// Resolve a dependency admission sequence to its protected semantic record.
pub fn dependency(root: &Path, sequence: u64) -> Result<Value> {
    traffic_recording_store::session_records::dependency(root, sequence)
}

pub use traffic_recording_store::session_records::query_dependency;

/// Read a retained Target observation tied to this recording and Replay attempt.
pub fn target_observation(root: &Path, report: &Path, observation_id: uuid::Uuid) -> Result<Value> {
    use crate::policy_evidence::{self, WitnessManifest};

    let value: Value = serde_json::from_slice(&std::fs::read(report)?)?;
    let report_source = value["case_dir"]
        .as_str()
        .context("Replay report source is missing")?;
    ensure!(
        value["mode"] == "session"
            && Path::new(report_source).canonicalize()? == root.canonicalize()?,
        "Replay report does not describe the selected Source session"
    );
    let manifest: WitnessManifest = serde_json::from_value(value["policy_witnesses"].clone())?;
    let path = policy_evidence::verify(report, &manifest)?;
    let graph = manifest
        .graph()
        .context("Target observation graph is missing")?;
    let id = observation_id.to_string();
    let index = graph
        .targets
        .iter()
        .position(|target| {
            target.id == id
                || target
                    .id
                    .strip_prefix(&id)
                    .is_some_and(|role| role.starts_with(':'))
        })
        .context("Target observation is absent from this Replay report")?;
    let context = value["target_observation_key_context"]
        .as_str()
        .context("Target observation key context is missing")?;
    let bytes = policy_evidence::read_target(&path, &manifest, index, Path::new(context))?;
    serde_json::from_slice(&bytes).context("Target observation is not a native event payload")
}
