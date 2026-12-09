use super::*;
use crate::{EventKind::*, StreamEvent};

fn event(sequence: u64, dependency: u64, kind: EventKind, start: Option<u64>) -> StreamEvent {
    StreamEvent {
        source: SourceEvent {
            sequence,
            dependency_sequence: dependency,
            kind,
            offset_micros: sequence,
        },
        receipt_start: start,
    }
}

fn resultset() -> Output {
    Output {
        parts: 1,
        chunks: VecDeque::from([
            chunk("h", OutputBoundary::Headers, true),
            chunk("r", OutputBoundary::Part, true),
            chunk("e", OutputBoundary::FramingEnd, true),
        ]),
    }
}

#[tokio::test]
async fn mysql_buffered_prefix_releases_an_interleaved_request_before_eof_flush() -> Result<()> {
    let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
    runtime.push_stream(
        vec![
            event(1, 1, Request, None),
            event(2, 1, ResponseHeadersStarted, None),
            event(3, 1, ResponseHeaders, Some(2)),
            event(4, 4, Request, None),
            event(5, 1, ResponsePartStarted, None),
            event(6, 1, ResponsePart, Some(5)),
            event(7, 1, ResponseEndStarted, None),
            event(8, 1, ResponseEnd, Some(7)),
            event(9, 4, ResponseEnd, None),
        ],
        true,
    )?;
    let claim = runtime.admit(1)?;
    claim.wait_ordered_delivery().await?;
    let mut writer = tokio::io::BufWriter::with_capacity(16 * 1024, Writer::default());
    let mut output = traffic_protocol::output::BufferedOutput::new(1, resultset().chunks);
    let other;
    {
        let delivery = deliver(&mut writer, &mut output, Some(&claim));
        tokio::pin!(delivery);
        assert!(futures_util::poll!(delivery.as_mut()).is_pending());
        assert_eq!(runtime.expected().unwrap().sequence, 4);
        other = runtime.admit(4)?;
        delivery.await?;
    }
    assert_eq!(writer.get_ref().writes, 1);
    assert_eq!(writer.get_ref().flushes, [b"hre".to_vec()]);
    assert!(!claim.complete());
    claim.publish()?;
    other.wait_ordered_delivery().await?;
    other.publish()?;
    assert!(runtime.complete());
    Ok(())
}

async fn before_next_request(
    cap: Option<Duration>,
) -> Result<(Arc<SequenceRuntime>, SequenceClaim)> {
    let runtime = SequenceRuntime::streaming_session(cap, [8]);
    runtime.push_stream(
        vec![
            event(1, 1, Request, None),
            event(2, 1, ResponseHeadersStarted, None),
            event(3, 1, ResponseHeaders, Some(2)),
            event(4, 1, ResponsePartStarted, None),
            event(5, 5, Request, None),
        ],
        false,
    )?;
    let first = runtime.admit(1)?;
    first
        .wait_delivery(Instant::now() + Duration::from_secs(1))
        .await?;
    Ok((runtime, first))
}

#[tokio::test]
async fn framing_end_releases_the_client_and_retires_only_at_its_source_receipt() -> Result<()> {
    let (runtime, first) = before_next_request(Some(Duration::ZERO)).await?;
    let mut writer = Writer::default();
    tokio::time::timeout(
        Duration::from_secs(1),
        deliver(&mut writer, &mut resultset(), Some(&first)),
    )
    .await??;
    assert_eq!(
        writer.flushes,
        [b"h".to_vec(), b"hr".to_vec(), b"hre".to_vec()]
    );
    first.publish()?;
    assert!(!first.complete());
    assert_eq!(runtime.expected().unwrap().sequence, 5);
    let next = runtime.admit(5)?;
    runtime.push_stream(
        vec![
            event(6, 1, ResponsePart, Some(4)),
            event(7, 1, ResponseEndStarted, None),
            event(8, 1, ResponseEnd, Some(7)),
            event(9, 5, ResponseEnd, None),
        ],
        true,
    )?;
    assert_eq!(runtime.expected().unwrap().sequence, 8);
    assert!(!first.complete());
    runtime.release_event_gate(8)?;
    assert!(first.complete());
    next.wait_delivery(Instant::now() + Duration::from_secs(1))
        .await?;
    next.publish()?;
    assert!(runtime.complete());
    Ok(())
}

#[tokio::test]
async fn failed_framing_end_flush_has_no_source_receipt() -> Result<()> {
    let (runtime, first) = before_next_request(Some(Duration::ZERO)).await?;
    let mut writer = Writer {
        fail_flush: Some(3),
        ..Default::default()
    };
    assert!(
        tokio::time::timeout(
            Duration::from_secs(1),
            deliver(&mut writer, &mut resultset(), Some(&first))
        )
        .await?
        .is_err()
    );
    drop(first);
    assert!(runtime.failed());
    assert_eq!(runtime.expected().unwrap().sequence, 5);
    Ok(())
}

#[tokio::test]
async fn recorded_timing_waits_for_the_source_end_before_writing() -> Result<()> {
    let (runtime, first) = before_next_request(None).await?;
    let (mut writer, mut reader) = tokio::io::duplex(16);
    let delivery = tokio::spawn(async move {
        deliver(&mut writer, &mut resultset(), Some(&first)).await?;
        first.publish()
    });
    let mut prefix = [0; 2];
    reader.read_exact(&mut prefix).await?;
    assert_eq!(&prefix, b"hr");
    assert!(
        tokio::time::timeout(Duration::from_millis(10), reader.read_u8())
            .await
            .is_err()
    );
    let _next = runtime.admit(5)?;
    runtime.push_stream(
        vec![
            event(6, 1, ResponsePart, Some(4)),
            event(7, 1, ResponseEndStarted, None),
            event(8, 1, ResponseEnd, Some(7)),
            event(9, 5, ResponseEnd, None),
        ],
        true,
    )?;
    assert_eq!(reader.read_u8().await?, b'e');
    delivery.await??;
    Ok(())
}
