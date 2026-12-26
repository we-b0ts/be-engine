//! Finite output shared by connection-local commands and ordered Replay.
//! The tracker checks the provider's chunk plan. Wire receipts and Source
//! scheduling stay with the caller that owns the connection.
use super::{OutputBoundary, OutputStream};
use anyhow::{Context, Result, ensure};
use tokio::io::{AsyncWrite, AsyncWriteExt};

pub struct OutputBoundaries {
    active: Option<OutputBoundary>,
    headers: bool,
    ended: bool,
    part_count: usize,
    remaining: usize,
}

impl OutputBoundaries {
    pub fn new(part_count: usize) -> Self {
        Self {
            active: None,
            headers: false,
            ended: false,
            part_count,
            remaining: part_count,
        }
    }

    pub fn headers_complete(&self) -> bool {
        self.headers
    }

    pub fn part_count(&self) -> usize {
        self.part_count
    }

    pub fn remaining_parts(&self) -> usize {
        self.remaining
    }

    /// True on the first chunk of a logical boundary, false on continuations.
    pub fn begin(&mut self, boundary: OutputBoundary) -> Result<bool> {
        ensure!(!self.ended, "native response has output after its end");
        if let Some(active) = self.active {
            ensure!(
                active == boundary,
                "native response changed an incomplete output boundary"
            );
            return Ok(false);
        }
        match boundary {
            OutputBoundary::Headers => ensure!(
                !self.headers && self.remaining == self.part_count,
                "native response repeated or reordered its headers"
            ),
            OutputBoundary::Part => ensure!(
                self.remaining != 0,
                "native response exceeded its declared part count"
            ),
            _ => ensure!(
                self.remaining == 0,
                "native response omitted declared output parts"
            ),
        }
        self.active = Some(boundary);
        Ok(true)
    }

    pub fn complete(&mut self) -> Result<()> {
        match self
            .active
            .take()
            .context("no active native output boundary")?
        {
            OutputBoundary::Headers => self.headers = true,
            OutputBoundary::Part => self.remaining -= 1,
            _ => self.ended = true,
        }
        Ok(())
    }

    pub fn finish(self) -> Result<()> {
        ensure!(
            self.ended && self.active.is_none(),
            "native response ended without a complete output boundary"
        );
        Ok(())
    }
}

pub async fn write_chunk(
    writer: &mut (impl AsyncWrite + Unpin + Send + ?Sized),
    output: &mut (impl OutputStream + ?Sized),
    bytes: &[u8],
) -> Result<()> {
    let written = writer.write_all(bytes).await;
    output.written(written.is_ok());
    written.context(output.write_context())
}

pub async fn flush(
    writer: &mut (impl AsyncWrite + Unpin + Send + ?Sized),
    output: &mut (impl OutputStream + ?Sized),
    boundary: OutputBoundary,
) -> Result<()> {
    let flushed = writer.flush().await;
    output.flushed(flushed.is_ok());
    flushed.context(output.flush_context(boundary))
}

/// Send an entire connection-local response with one final flush.
/// Peer termination and process stop require a recorded sequence.
pub async fn deliver_unsequenced(
    writer: &mut (impl AsyncWrite + Unpin + Send + ?Sized),
    output: &mut (impl OutputStream + ?Sized),
) -> Result<()> {
    let mut boundaries = OutputBoundaries::new(output.part_count());
    while let Some(chunk) = output.next()? {
        ensure!(
            matches!(
                chunk.boundary,
                OutputBoundary::Headers
                    | OutputBoundary::Part
                    | OutputBoundary::End
                    | OutputBoundary::FramingEnd
            ),
            "native termination requires recorded headers and parts"
        );
        boundaries.begin(chunk.boundary)?;
        write_chunk(writer, output, &chunk.bytes).await?;
        if chunk.complete {
            if matches!(
                chunk.boundary,
                OutputBoundary::End | OutputBoundary::FramingEnd
            ) {
                flush(writer, output, chunk.boundary).await?;
            }
            boundaries.complete()?;
        }
    }
    boundaries.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::{BufferedOutput, OutputChunk};
    use OutputBoundary::*;
    use bytes::Bytes;

    struct Observed {
        chunks: BufferedOutput,
        writes: Vec<bool>,
        flushes: Vec<bool>,
    }

    impl Observed {
        fn new(boundaries: &[(OutputBoundary, bool)]) -> Self {
            Self {
                chunks: BufferedOutput::new(
                    1,
                    boundaries
                        .iter()
                        .enumerate()
                        .map(|(index, &(boundary, complete))| OutputChunk {
                            boundary,
                            complete,
                            bytes: Bytes::from(vec![index as u8]),
                        }),
                ),
                writes: Vec::new(),
                flushes: Vec::new(),
            }
        }
    }

    impl OutputStream for Observed {
        fn part_count(&self) -> usize {
            self.chunks.part_count()
        }
        fn next(&mut self) -> Result<Option<OutputChunk>> {
            self.chunks.next()
        }
        fn written(&mut self, success: bool) {
            self.writes.push(success);
        }
        fn flushed(&mut self, success: bool) {
            self.flushes.push(success);
        }
    }

    #[tokio::test]
    async fn fragmented_command_keeps_all_writes_and_only_flushes_a_complete_end() {
        for end in [End, FramingEnd] {
            let mut output = Observed::new(&[
                (Headers, true),
                (Part, false),
                (Part, true),
                (end, false),
                (end, true),
            ]);
            let mut writer = Vec::new();
            deliver_unsequenced(&mut writer, &mut output).await.unwrap();
            assert_eq!(writer, [0, 1, 2, 3, 4]);
            assert_eq!(output.writes, [true; 5]);
            assert_eq!(output.flushes, [true]);
        }
    }

    #[tokio::test]
    async fn unsequenced_delivery_cannot_acknowledge_recorded_termination_or_partial_output() {
        for boundary in [ServerEof, TargetStop, ClientTermination] {
            let mut output = Observed::new(&[(Part, true), (boundary, true)]);
            let mut writer = Vec::new();
            assert!(deliver_unsequenced(&mut writer, &mut output).await.is_err());
            assert_eq!(writer, [0]);
            assert!(output.flushes.is_empty());
        }
        let mut output = Observed::new(&[(Part, true), (End, false)]);
        assert!(
            deliver_unsequenced(&mut Vec::new(), &mut output)
                .await
                .is_err()
        );
        assert!(output.flushes.is_empty());
    }

    #[tokio::test]
    async fn disconnected_writer_reports_the_failed_write_without_flushing() {
        let (mut writer, client) = tokio::io::duplex(16);
        drop(client);
        let mut output = Observed::new(&[(Part, true), (End, true)]);
        assert!(deliver_unsequenced(&mut writer, &mut output).await.is_err());
        assert_eq!(output.writes, [false]);
        assert!(output.flushes.is_empty());
    }
}
