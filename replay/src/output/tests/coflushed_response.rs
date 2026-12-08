use super::*;
use crate::{EventKind::*, StreamEvent};
use traffic_protocol::output::BufferedOutput;

fn finite_response() -> BufferedOutput {
    BufferedOutput::new(
        0,
        [
            chunk("headers", OutputBoundary::Headers, true),
            chunk("body", OutputBoundary::End, true),
        ],
    )
}

fn session(end_offset: u64) -> Result<Arc<SequenceRuntime>> {
    let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
    runtime.push_stream(
        [
            (Request, 1, None),
            (ResponseHeadersStarted, 2, None),
            (ResponseEndStarted, 3, None),
            (ResponseHeaders, 4, Some(2)),
            (ResponseEnd, end_offset, Some(3)),
        ]
        .into_iter()
        .enumerate()
        .map(
            |(index, (kind, offset_micros, receipt_start))| StreamEvent {
                source: SourceEvent {
                    sequence: index as u64 + 1,
                    dependency_sequence: 1,
                    kind,
                    offset_micros,
                },
                receipt_start,
            },
        )
        .collect(),
        true,
    )?;
    Ok(runtime)
}

#[tokio::test]
async fn shared_response_receipt_uses_one_write() -> Result<()> {
    let runtime = session(4)?;
    let claim = runtime.admit(1)?;
    claim.wait_ordered_delivery().await?;
    let mut writer = Writer {
        fail_write: Some(2),
        ..Default::default()
    };
    deliver(&mut writer, &mut finite_response(), Some(&claim)).await?;
    assert_eq!(writer.writes, 1);
    assert_eq!(writer.flushes, [b"headersbody".to_vec()]);
    assert_eq!(runtime.expected().unwrap().kind, ResponseEnd);
    claim.publish()?;
    assert!(runtime.complete());
    Ok(())
}

#[tokio::test]
async fn distinct_flushes_keep_their_own_delivery_boundaries() -> Result<()> {
    let runtime = session(5)?;
    let claim = runtime.admit(1)?;
    claim.wait_ordered_delivery().await?;
    let mut writer = Writer {
        fail_write: Some(2),
        ..Default::default()
    };
    assert!(
        deliver(&mut writer, &mut finite_response(), Some(&claim))
            .await
            .is_err()
    );
    assert_eq!(writer.flushes, [b"headers".to_vec()]);
    assert_eq!(runtime.expected().unwrap().kind, ResponseEnd);
    Ok(())
}

#[tokio::test]
async fn failed_shared_flush_publishes_neither_receipt() -> Result<()> {
    let runtime = session(4)?;
    let claim = runtime.admit(1)?;
    claim.wait_ordered_delivery().await?;
    let mut writer = Writer {
        fail_flush: Some(1),
        ..Default::default()
    };
    assert!(
        deliver(&mut writer, &mut finite_response(), Some(&claim))
            .await
            .is_err()
    );
    assert_eq!(runtime.expected().unwrap().kind, ResponseHeaders);
    assert!(!runtime.complete());
    Ok(())
}

fn mysql_rows() -> BufferedOutput {
    BufferedOutput::new(
        2,
        [
            chunk("header", OutputBoundary::Headers, true),
            chunk("row1", OutputBoundary::Part, true),
            chunk("row2", OutputBoundary::Part, true),
            chunk("eof", OutputBoundary::FramingEnd, true),
        ],
    )
}

fn mysql_session() -> Result<Arc<SequenceRuntime>> {
    let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
    runtime.push_stream(
        [
            (Request, None),
            (ResponseHeadersStarted, None),
            (ResponseHeaders, Some(2)),
            (ResponsePartStarted, None),
            (ResponsePart, Some(4)),
            (ResponsePartStarted, None),
            (ResponsePart, Some(6)),
            (ResponseEndStarted, None),
            (ResponseEnd, Some(8)),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (kind, receipt_start))| StreamEvent {
            source: SourceEvent {
                sequence: index as u64 + 1,
                dependency_sequence: 1,
                kind,
                offset_micros: index as u64,
            },
            receipt_start,
        })
        .collect(),
        true,
    )?;
    Ok(runtime)
}

#[tokio::test]
async fn contiguous_mysql_rows_share_the_eof_write_in_fast_session() -> Result<()> {
    let runtime = mysql_session()?;
    let claim = runtime.admit(1)?;
    claim.wait_ordered_delivery().await?;
    let mut writer = tokio::io::BufWriter::new(Writer::default());
    deliver(&mut writer, &mut mysql_rows(), Some(&claim)).await?;
    let transport = writer.get_ref();
    assert_eq!(transport.writes, 2);
    assert_eq!(
        transport.flushes,
        [b"header".to_vec(), b"headerrow1row2eof".to_vec()]
    );
    assert_eq!(runtime.expected().unwrap().kind, ResponseEndStarted);
    assert_eq!(claim.reserved_kind(), Some(ResponseEnd));
    claim.publish()?;
    assert!(runtime.complete());
    Ok(())
}

#[tokio::test]
async fn failed_mysql_tail_flush_keeps_its_rows_and_eof_pending() -> Result<()> {
    let runtime = mysql_session()?;
    let claim = runtime.admit(1)?;
    claim.wait_ordered_delivery().await?;
    let mut writer = tokio::io::BufWriter::new(Writer {
        fail_flush: Some(2),
        ..Writer::default()
    });
    assert!(
        deliver(&mut writer, &mut mysql_rows(), Some(&claim))
            .await
            .is_err()
    );
    assert_eq!(runtime.expected().unwrap().sequence, 4);
    assert!(!runtime.complete());
    Ok(())
}

#[tokio::test]
async fn mysql_rows_flush_before_a_later_timer_gate() -> Result<()> {
    let runtime = mysql_session()?;
    let gate = runtime.hold_learned_timer(6).unwrap();
    let claim = runtime.admit(1)?;
    claim.wait_ordered_delivery().await?;
    let mut writer = tokio::io::BufWriter::new(Writer::default());
    let mut rows = mysql_rows();
    {
        let write = deliver(&mut writer, &mut rows, Some(&claim));
        tokio::pin!(write);
        assert!(futures_util::poll!(write.as_mut()).is_pending());
        assert_eq!(runtime.expected().unwrap().sequence, 6);
        drop(gate);
        write.await?;
    }
    assert_eq!(
        writer.get_ref().flushes,
        [
            b"header".to_vec(),
            b"headerrow1".to_vec(),
            b"headerrow1row2".to_vec(),
            b"headerrow1row2eof".to_vec()
        ]
    );
    claim.publish()?;
    assert!(runtime.complete());
    Ok(())
}
