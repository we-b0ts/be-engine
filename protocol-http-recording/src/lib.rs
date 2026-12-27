//! Recorder-side HTTP transport. The shared HTTP provider owns message formats
//! and stream selection. This client observes both peers and actual writes.

pub mod client;
pub mod forward;
pub mod stream_capture;
pub mod termination;
pub mod wire_events;
