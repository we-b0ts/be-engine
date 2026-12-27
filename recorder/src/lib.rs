//! Recording admission, durable event queues, finite capture receipts and sealing.

pub use traffic_recording_store::{artifact_file, storage};
mod clock;
mod extensions;
pub use clock::RecordingClock;
pub use extensions::RecordingExtensions;
pub use traffic_protocol::capture::CaptureSnapshot as CapturedEvent;
mod jsonl {
    pub use traffic_recording_store::writer::{
        BufferedJsonlWriter, JsonlBufferSettings, JsonlWriterPool,
    };
}
pub mod ledger;
mod session;
pub mod source_process;
#[cfg(test)]
mod tests;
mod writer;

pub use jsonl::JsonlBufferSettings;
pub use traffic_model::recording::{CaseContext, TrafficJsonlMode};
pub use traffic_protocol::capture::{DependencyConnectFailureEvent, ProxyErrorEvent};
pub use writer::{CaptureOptions, RecordEnvelope, RecorderWriter};

use traffic_model::recording::CapturePhase;
use uuid::Uuid;

/// The host retains its admission and activity reservations while queued storage
/// borrows this view. Dropping the queued scope releases those original guards.
pub trait CaptureScope: Send + Sync {
    fn context(&self) -> CaptureContext<'_>;
}

pub struct CaptureContext<'a> {
    pub cases: &'a [(CaseContext, &'static str)],
    pub bootstrap_open: bool,
    pub ambiguous_active_cases: usize,
    pub process_owned_rule: Option<&'a str>,
    pub process_rule_ids: &'a [String],
    pub unattributed_reason: Option<&'static str>,
    pub observed_case: Option<Uuid>,
    pub shutdown_case_id: Option<Uuid>,
    pub phase: CapturePhase,
    pub capture: Option<&'a ledger::CaptureReservation>,
}

pub struct GlobalDependencyAttribution {
    pub reason: &'static str,
    pub phase: &'static str,
    pub matched_by: String,
}

pub fn should_write_traffic_event(
    mode: TrafficJsonlMode,
    event: &impl traffic_protocol::capture::CaptureEvidence,
) -> bool {
    match mode {
        TrafficJsonlMode::Full => true,
        TrafficJsonlMode::Off => false,
        TrafficJsonlMode::Errors => event.capture_facts().traffic_error,
    }
}

#[cfg(feature = "test-support")]
pub mod test_support {
    pub use crate::jsonl::JsonlWriterPool;
    pub use crate::ledger::persistence::LedgerWriter;
}
