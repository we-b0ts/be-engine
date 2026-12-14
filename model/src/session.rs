//! Application and primary HTTP events in a recording session.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::observation::timer::{SOURCE_TIMER_KIND, SourceTimerEvent};

/// The recording engine closed the primary connection during shutdown.
pub const ENGINE_SHUTDOWN_CANCEL_REASON: &str = "engine_shutdown";

/// Unix exit status reported for a process terminated by SIGKILL.
pub const SIGKILL_EXIT_STATUS: i32 = 128 + 9;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event_type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionEvent {
    Scheduler {
        job: Box<crate::observation::scheduler::SchedulerEvent>,
    },
    SourceStart,
    Ready,
    Stop,
    SourceExit {
        status: Option<i32>,
        /// Recorder sent SIGKILL after its requested graceful stop timed out.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        forced_by_recorder: bool,
    },
    SourceTimer {
        timer: SourceTimerEvent,
    },
    PrimaryRequest {
        exchange: Uuid,
        request: Value,
    },
    PrimaryResponseHeaders {
        exchange: Uuid,
        response: Value,
    },
    PrimaryResponsePart {
        exchange: Uuid,
        part: u64,
        data_base64: String,
    },
    PrimaryResponseTrailers {
        exchange: Uuid,
        trailers: Value,
    },
    PrimaryResponseEnd {
        exchange: Uuid,
    },
    PrimaryCancel {
        exchange: Uuid,
        reason: String,
    },
}

impl SessionEvent {
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Scheduler { .. } => "scheduler",
            Self::SourceStart => "source_start",
            Self::Ready => "ready",
            Self::Stop => "stop",
            Self::SourceExit { .. } => "source_exit",
            Self::SourceTimer { .. } => SOURCE_TIMER_KIND,
            Self::PrimaryRequest { .. } => "primary_request",
            Self::PrimaryResponseHeaders { .. } => "primary_response_headers",
            Self::PrimaryResponsePart { .. } => "primary_response_part",
            Self::PrimaryResponseTrailers { .. } => "primary_response_trailers",
            Self::PrimaryResponseEnd { .. } => "primary_response_end",
            Self::PrimaryCancel { .. } => "primary_cancel",
        }
    }
}
