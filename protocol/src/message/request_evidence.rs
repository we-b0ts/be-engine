//! The fixed JSON layout shared by native Target request evidence.
use serde::Serialize;
use std::borrow::Cow;

#[derive(Serialize)]
pub struct RequestValueEvidence<'a> {
    capture: Capture,
    location: Cow<'a, str>,
}

impl<'a> RequestValueEvidence<'a> {
    pub fn new(location: impl Into<Cow<'a, str>>, bytes: &[u8]) -> Self {
        let captured = traffic_model::capture::capture_body(bytes, usize::MAX);
        Self {
            capture: Capture {
                data: captured.data,
                encoding: captured.encoding,
                original_len: captured.original_len,
                stored_len: captured.stored_len,
                truncated: captured.truncated,
            },
            location: location.into(),
        }
    }
}

// Keep the key order used by the existing JSON evidence, including its digest.
#[derive(Serialize)]
struct Capture {
    data: String,
    encoding: &'static str,
    original_len: usize,
    stored_len: usize,
    truncated: bool,
}
