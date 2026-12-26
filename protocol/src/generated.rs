//! Provider-owned field selection for generated inputs already present in a
//! protected request. The host supplies only admitted requests in this Case.
use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::Value;

/// A provider may group selectors that visit the same field under one slot.
/// The host checks emitted strings against the digests assigned to that slot.
/// Providers do not select an owner, read recording paths or advance Replay.
pub trait RequestFields: Send {
    fn register(&mut self, selector: &Value) -> Result<usize>;
    fn visit(&self, request: &Value, emit: &mut dyn FnMut(usize, &str)) -> Result<()>;
}

/// Borrow the recorded bytes instead of copying a large request envelope.
#[derive(Deserialize)]
pub struct CapturedBytes<'a> {
    encoding: &'a str,
    data: &'a str,
    truncated: bool,
}

impl CapturedBytes<'_> {
    pub fn complete(&self) -> Option<Vec<u8>> {
        if self.truncated || self.encoding != "base64" {
            return None;
        }
        STANDARD.decode(self.data).ok()
    }
}
