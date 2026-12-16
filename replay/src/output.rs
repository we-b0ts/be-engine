//! Deliver finite native output with shared ordering and wire completion receipts.
use anyhow::{Context, Result, ensure};
use bytes::{Buf, Bytes, BytesMut};
use std::io::{self, ErrorKind};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    time::Duration,
};
use traffic_protocol::output::{OutputBoundary, OutputStream};

use crate::{EventKind, SequenceClaim};

const BUFFERED_OUTPUT_WAIT: Duration = Duration::from_millis(3);

/// Advance streamed headers and parts after their required write or flush.
/// The caller retains the terminal receipt and the once-only semantic completion.
pub async fn deliver(
    writer: &mut (impl AsyncWrite + Unpin + Send + ?Sized),
    output: &mut (impl OutputStream + ?Sized),
    sequence: Option<&SequenceClaim>,
) -> Result<()> {
    deliver_with_stall_recovery(
        writer,
        output,
        sequence,
        None::<fn(usize) -> std::future::Pending<Result<()>>>,
    )
    .await
}

/// A stalled exact read may reserve the entire remaining result while the
/// ordinary writer waits for its next row. The callback returns after reserving
/// that many rows and the normal end.
pub async fn deliver_with_stall_recovery<F: Future<Output = Result<()>>>(
    writer: &mut (impl AsyncWrite + Unpin + Send + ?Sized),
    output: &mut (impl OutputStream + ?Sized),
    sequence: Option<&SequenceClaim>,
    reserve_stalled_tail: Option<impl Fn(usize) -> F>,
) -> Result<()> {
    let sequence = sequence.filter(|claim| {
        matches!(
            claim.reserved_kind(),
            Some(
                EventKind::ResponseHeaders
                    | EventKind::TargetStop
                    | EventKind::ClientTermination
                    | EventKind::ServerTermination
            )
        )
    });
    let mut cursor = Cursor::new(
        output.part_count(),
        output.finishes_with_framing_end()
            && sequence.is_some_and(SequenceClaim::uses_unpaced_session),
        sequence,
    );
    let mut buffered_prefix = None;
    while let Some(chunk) = output.next()? {
        let first_chunk = cursor.active.is_none();
        let no_bytes = matches!(
            chunk.boundary,
            OutputBoundary::TargetStop
                | OutputBoundary::ClientTermination
                | OutputBoundary::ServerEof
        );
        ensure!(
            !no_bytes || chunk.bytes.is_empty() && chunk.complete,
            "native termination must be a complete, zero-byte boundary"
        );
        let begin = cursor.begin(chunk.boundary, reserve_stalled_tail.as_ref());
        if let Some(prefix) = buffered_prefix
            && first_chunk
        {
            tokio::pin!(begin);
            match tokio::time::timeout(BUFFERED_OUTPUT_WAIT, begin.as_mut()).await {
                Ok(ready) => ready?,
                Err(_) => {
                    // A client may need the prefix before the next event can occur.
                    flush(writer, output, prefix).await?;
                    buffered_prefix = None;
                    begin.await?;
                }
            }
        } else {
            begin.await?;
        }
        if let Some(sequence) = sequence
            && first_chunk
            && chunk.boundary == OutputBoundary::Headers
            && chunk.complete
            && cursor.part_count == 0
            && output.complete_end_is_next()
            && let Some(ticket) = sequence.reserve_coflushed_end()?
        {
            let end = output.next()?.context("finite response end is missing")?;
            ensure!(
                end.complete && end.boundary == OutputBoundary::End,
                "finite response did not supply its advertised end"
            );
            write_coflushed(writer, output, chunk.bytes, end.bytes).await?;
            sequence.publish_coflushed_headers(ticket)?;
            cursor.active = None;
            cursor.headers = true;
            cursor.ended = true;
            continue;
        }
        if chunk.boundary == OutputBoundary::ServerEof {
            writer
                .shutdown()
                .await
                .context("deliver recorded server EOF")?;
        } else if chunk.boundary == OutputBoundary::ClientTermination {
            if !cursor.client_closed {
                observe_client_close(output).await?;
            }
        } else if !no_bytes && !cursor.client_closed {
            let written = writer.write_all(&chunk.bytes).await;
            output.written(written.is_ok());
            if let Err(error) = written.context(output.write_context()) {
                cursor
                    .accept_client_close(output, chunk.boundary, error)
                    .await?;
            }
            if cursor.buffer_result
                && matches!(
                    chunk.boundary,
                    OutputBoundary::Headers | OutputBoundary::Part
                )
            {
                buffered_prefix = Some(chunk.boundary);
            }
        }
        if chunk.complete {
            cursor.finish(writer, output, chunk.boundary).await?;
        }
    }
    ensure!(
        cursor.ended && cursor.active.is_none(),
        "native response ended without a complete output boundary"
    );
    Ok(())
}

async fn write_coflushed(
    writer: &mut (impl AsyncWrite + Unpin + Send + ?Sized),
    output: &mut (impl OutputStream + ?Sized),
    headers: Bytes,
    body: Bytes,
) -> Result<()> {
    let written = if body.is_empty() {
        writer.write_all(&headers).await
    } else if writer.is_write_vectored() {
        AsyncWriteExt::write_all_buf(&mut &mut *writer, &mut headers.chain(body)).await
    } else {
        let mut response = BytesMut::with_capacity(headers.len() + body.len());
        response.extend_from_slice(&headers);
        response.extend_from_slice(&body);
        writer.write_all(&response).await
    };
    output.written(written.is_ok());
    written.context(output.write_context())?;
    flush(writer, output, OutputBoundary::End).await
}

struct Cursor<'a> {
    sequence: Option<&'a SequenceClaim>,
    active: Option<OutputBoundary>,
    headers: bool,
    ended: bool,
    part_count: usize,
    parts: usize,
    part_budget: usize,
    batch_parts: usize,
    coflushed_tail_parts: usize,
    buffer_result: bool,
    client_closed: bool,
}

impl<'a> Cursor<'a> {
    fn new(part_count: usize, buffer_result: bool, sequence: Option<&'a SequenceClaim>) -> Self {
        Self {
            sequence,
            active: None,
            headers: false,
            ended: false,
            part_count,
            parts: 0,
            part_budget: 0,
            batch_parts: 0,
            coflushed_tail_parts: 0,
            buffer_result,
            client_closed: false,
        }
    }

    async fn accept_client_close(
        &mut self,
        output: &mut (impl OutputStream + ?Sized),
        boundary: OutputBoundary,
        error: anyhow::Error,
    ) -> Result<()> {
        let event = self.sequence.and_then(SequenceClaim::reserved_event);
        if !self.headers
            || boundary != OutputBoundary::Part
            || event.is_none_or(|event| event.kind != EventKind::ResponsePart)
            || !output.finishes_with_client_termination()
            || !error.downcast_ref::<io::Error>().is_some_and(|error| {
                matches!(
                    error.kind(),
                    ErrorKind::BrokenPipe
                        | ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::UnexpectedEof
                )
            })
        {
            return Err(error);
        }

        observe_client_close(output).await?;
        self.client_closed = true;
        let event = event.expect("reserved response part");
        tracing::info!(
            sequence = event.sequence,
            dependency = event.dependency_sequence,
            "client closed before the remaining recorded response parts"
        );
        Ok(())
    }

    async fn begin<F: Future<Output = Result<()>>>(
        &mut self,
        boundary: OutputBoundary,
        reserve_stalled_tail: Option<&impl Fn(usize) -> F>,
    ) -> Result<()> {
        ensure!(!self.ended, "native response has output after its end");
        if let Some(active) = self.active {
            ensure!(
                active == boundary,
                "native response changed an incomplete output boundary"
            );
            return Ok(());
        }
        match boundary {
            OutputBoundary::Headers => {
                ensure!(
                    !self.headers && self.parts == 0,
                    "native response repeated or reordered its headers"
                );
            }
            OutputBoundary::Part => {
                ensure!(
                    self.parts < self.part_count,
                    "native response exceeded its declared part count"
                );
                ensure!(
                    self.sequence.is_none() || self.headers,
                    "native streamed output precedes its headers"
                );
            }
            OutputBoundary::End
            | OutputBoundary::FramingEnd
            | OutputBoundary::TargetStop
            | OutputBoundary::ServerEof
            | OutputBoundary::ClientTermination => {
                ensure!(
                    matches!(boundary, OutputBoundary::End | OutputBoundary::FramingEnd)
                        || self.sequence.is_some(),
                    "native termination requires recorded headers and parts"
                );
                ensure!(
                    self.parts == self.part_count,
                    "native response omitted declared output parts"
                );
                ensure!(
                    self.sequence.is_none()
                        || self.headers
                        || (self.part_count == 0
                            && matches!(
                                (
                                    boundary,
                                    self.sequence.and_then(SequenceClaim::reserved_kind)
                                ),
                                (OutputBoundary::TargetStop, Some(EventKind::TargetStop))
                                    | (
                                        OutputBoundary::ServerEof,
                                        Some(EventKind::ServerTermination)
                                    )
                                    | (
                                        OutputBoundary::ClientTermination,
                                        Some(EventKind::ClientTermination)
                                    )
                            )),
                    "native streamed response omitted its headers"
                );
            }
        }
        if self.coflushed_tail_parts != 0 {
            ensure!(
                matches!(
                    boundary,
                    OutputBoundary::Part | OutputBoundary::End | OutputBoundary::FramingEnd
                ),
                "co-flushed response requires rows followed by a normal end"
            );
        } else if let Some(sequence) = self.sequence {
            self.reserve(sequence, boundary, reserve_stalled_tail)
                .await?;
        }
        self.active = Some(boundary);
        Ok(())
    }

    async fn reserve<F: Future<Output = Result<()>>>(
        &mut self,
        sequence: &SequenceClaim,
        boundary: OutputBoundary,
        reserve_stalled_tail: Option<&impl Fn(usize) -> F>,
    ) -> Result<()> {
        if boundary == OutputBoundary::Part && self.part_budget != 0 {
            return Ok(());
        }
        if boundary == OutputBoundary::Part
            && self.parts == 0
            && self.buffer_result
            && sequence.reserve_contiguous_tail(self.part_count)?
        {
            self.coflushed_tail_parts = self.part_count;
            return Ok(());
        }
        let expected = match boundary {
            OutputBoundary::Headers => EventKind::ResponseHeaders,
            OutputBoundary::Part => EventKind::ResponsePart,
            OutputBoundary::FramingEnd if sequence.reserve_framing_end()? => return Ok(()),
            OutputBoundary::End | OutputBoundary::FramingEnd => EventKind::ResponseEnd,
            OutputBoundary::ServerEof => EventKind::ServerTermination,
            OutputBoundary::TargetStop => return sequence.wait_target_stop().await,
            OutputBoundary::ClientTermination => return sequence.wait_client_termination().await,
        };
        let remaining = self.part_count - self.parts;
        let coflushing = if boundary == OutputBoundary::Part
            && let Some(reserve) = reserve_stalled_tail
        {
            tokio::select! {
                biased;
                ordered = sequence.wait_ordered_delivery() => { ordered?; false }
                recovered = reserve(remaining) => {
                    recovered?;
                    sequence.wait_ordered_delivery().await?;
                    true
                }
            }
        } else {
            sequence.wait_ordered_delivery().await?;
            false
        };
        ensure!(
            sequence.reserved_kind() == Some(expected),
            "native output differs from its recorded boundary"
        );
        if coflushing {
            self.coflushed_tail_parts = remaining;
        } else if boundary == OutputBoundary::Part {
            self.part_budget = sequence.consecutive_parts(remaining);
            ensure!(
                self.part_budget > 0,
                "native output part has no recorded boundary"
            );
        }
        Ok(())
    }

    async fn finish(
        &mut self,
        writer: &mut (impl AsyncWrite + Unpin + Send + ?Sized),
        output: &mut (impl OutputStream + ?Sized),
        boundary: OutputBoundary,
    ) -> Result<()> {
        match boundary {
            OutputBoundary::Headers => {
                if let Some(sequence) = self.sequence {
                    if !self.buffer_result {
                        flush(writer, output, boundary).await?;
                    }
                    sequence.publish()?;
                }
                self.headers = true;
            }
            OutputBoundary::Part => {
                self.parts += 1;
                if let Some(sequence) = self.sequence
                    && self.coflushed_tail_parts == 0
                {
                    self.part_budget -= 1;
                    self.batch_parts += 1;
                    if self.part_budget == 0 {
                        if !self.buffer_result
                            && !self.client_closed
                            && let Err(error) = flush(writer, output, boundary).await
                        {
                            self.accept_client_close(output, boundary, error).await?;
                        }
                        if self.client_closed {
                            sequence.retire_client_closed_parts(self.batch_parts)?;
                        } else {
                            sequence.publish_parts(self.batch_parts)?;
                        }
                        self.batch_parts = 0;
                    }
                }
            }
            OutputBoundary::End
            | OutputBoundary::FramingEnd
            | OutputBoundary::TargetStop
            | OutputBoundary::ServerEof
            | OutputBoundary::ClientTermination => {
                if matches!(boundary, OutputBoundary::End | OutputBoundary::FramingEnd) {
                    flush(writer, output, boundary).await?;
                }
                if self.coflushed_tail_parts != 0 {
                    self.sequence
                        .expect("co-flushed response has a sequence claim")
                        .publish_coflushed_tail(self.coflushed_tail_parts)?;
                }
                self.ended = true;
            }
        }
        self.active = None;
        Ok(())
    }
}

async fn observe_client_close(output: &mut (impl OutputStream + ?Sized)) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(30), output.wait_for_client_close())
        .await
        .context("client did not close the recorded native response")?
}

async fn flush(
    writer: &mut (impl AsyncWrite + Unpin + Send + ?Sized),
    output: &mut (impl OutputStream + ?Sized),
    boundary: OutputBoundary,
) -> Result<()> {
    let flushed = writer.flush().await;
    output.flushed(flushed.is_ok());
    flushed.context(output.flush_context(boundary))
}

#[cfg(test)]
mod tests;
