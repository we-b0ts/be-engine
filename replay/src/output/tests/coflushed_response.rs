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
