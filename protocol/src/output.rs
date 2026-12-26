//! Native response bytes and logical output boundaries supplied to the host.
use crate::connection::ResponseFramer;
use anyhow::Result;
use bytes::Bytes;
use std::collections::VecDeque;

pub mod delivery;
mod vectored;
pub use vectored::{BatchWrite, MAX_MESSAGE_BATCH_FRAMES, write_message_batch};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputBoundary {
    Headers,
    Part,
    End,
    /// A successful result's wire terminator can follow its complete payload
    /// in fast Session Replay. Its recorded End still needs a flush receipt.
    FramingEnd,
    /// The peer ended the response before a normal protocol end marker.
    ClientTermination,
    /// The upstream closed its write half before sending response headers.
    ServerEof,
    /// An engine-observed process stop. This boundary carries no wire bytes.
    TargetStop,
}

pub struct OutputChunk {
    pub bytes: Bytes,
    pub boundary: OutputBoundary,
    /// The last chunk of this logical output event. A Part event can have
    /// several chunks, and a response can contain several complete Part events.
    pub complete: bool,
}

/// A finite native response plan. Encoding owns wire framing and immutable
/// boundary facts. The host owns waits, writes, flushes and delivery receipts.
pub trait OutputStream: Send {
    fn part_count(&self) -> usize;
    fn next(&mut self) -> Result<Option<OutputChunk>>;
    /// Let the provider's framer take its typed payload before wire encoding.
    fn native_payload(&mut self) -> Option<&mut dyn std::any::Any> {
        None
    }
    /// The next chunk can be framed with the current chunk before either write.
    fn complete_end_is_next(&self) -> bool {
        false
    }
    /// The buffered response has a normal protocol framing end after its parts.
    fn finishes_with_framing_end(&self) -> bool {
        false
    }
    /// The captured stream ends at a client close instead of a normal end.
    fn finishes_with_client_termination(&self) -> bool {
        false
    }
    fn wait_for_client_close(&mut self) -> crate::connection::NativeFuture<'_, ()> {
        Box::pin(async { anyhow::bail!("native output cannot observe client termination") })
    }
    fn written(&mut self, _success: bool) {}
    fn flushed(&mut self, _success: bool) {}
    fn write_context(&self) -> &'static str {
        "failed to write native response"
    }
    fn flush_context(&self, _boundary: OutputBoundary) -> &'static str {
        "failed to flush native response"
    }
}

pub struct SingleOutput(Option<Bytes>);

/// An owned finite chunk plan retains native boundaries until actual delivery.
pub struct BufferedOutput {
    parts: usize,
    chunks: VecDeque<OutputChunk>,
}

impl BufferedOutput {
    pub fn new(parts: usize, chunks: impl IntoIterator<Item = OutputChunk>) -> Self {
        Self {
            parts,
            chunks: chunks.into_iter().collect(),
        }
    }
}

impl OutputStream for BufferedOutput {
    fn part_count(&self) -> usize {
        self.parts
    }

    fn next(&mut self) -> Result<Option<OutputChunk>> {
        Ok(self.chunks.pop_front())
    }
    fn complete_end_is_next(&self) -> bool {
        self.chunks
            .front()
            .is_some_and(|chunk| chunk.complete && chunk.boundary == OutputBoundary::End)
    }
    fn finishes_with_framing_end(&self) -> bool {
        self.chunks
            .back()
            .is_some_and(|chunk| chunk.complete && chunk.boundary == OutputBoundary::FramingEnd)
    }
}

/// Apply connection-local native framing while retaining the original logical
/// boundaries and the encoder's write observations.
pub struct FramedOutput<'a> {
    output: Box<dyn OutputStream>,
    framer: &'a mut dyn ResponseFramer,
}

impl<'a> FramedOutput<'a> {
    pub fn new(output: Box<dyn OutputStream>, framer: &'a mut dyn ResponseFramer) -> Self {
        Self { output, framer }
    }
}

impl OutputStream for FramedOutput<'_> {
    fn part_count(&self) -> usize {
        self.output.part_count()
    }
    fn next(&mut self) -> Result<Option<OutputChunk>> {
        let Some(mut chunk) = self.output.next()? else {
            return Ok(None);
        };
        if chunk.boundary == OutputBoundary::TargetStop {
            self.framer.target_stopped();
        } else if !matches!(
            chunk.boundary,
            OutputBoundary::ClientTermination | OutputBoundary::ServerEof
        ) {
            chunk.bytes = self.framer.frame(chunk.bytes)?;
        }
        Ok(Some(chunk))
    }
    fn complete_end_is_next(&self) -> bool {
        self.output.complete_end_is_next()
    }
    fn finishes_with_framing_end(&self) -> bool {
        self.output.finishes_with_framing_end()
    }
    fn finishes_with_client_termination(&self) -> bool {
        self.output.finishes_with_client_termination()
    }
    fn wait_for_client_close(&mut self) -> crate::connection::NativeFuture<'_, ()> {
        self.framer.wait_for_client_close()
    }
    fn written(&mut self, success: bool) {
        self.output.written(success);
    }
    fn flushed(&mut self, success: bool) {
        self.output.flushed(success);
    }
    fn write_context(&self) -> &'static str {
        self.output.write_context()
    }
    fn flush_context(&self, boundary: OutputBoundary) -> &'static str {
        self.output.flush_context(boundary)
    }
}

impl SingleOutput {
    pub fn new(bytes: Bytes) -> Self {
        Self(Some(bytes))
    }
}

impl OutputStream for SingleOutput {
    fn part_count(&self) -> usize {
        0
    }

    fn next(&mut self) -> Result<Option<OutputChunk>> {
        Ok(self.0.take().map(|bytes| OutputChunk {
            bytes,
            boundary: OutputBoundary::End,
            complete: true,
        }))
    }
}
