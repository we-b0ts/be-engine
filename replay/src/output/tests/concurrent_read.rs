use super::*;
use crate::{EventKind::*, StreamEvent, early_reply::ReplyOrder};

fn event(seq: u64, dependency: u64, kind: EventKind, start: Option<u64>) -> StreamEvent {
    StreamEvent {
        source: SourceEvent {
            sequence: seq,
            dependency_sequence: dependency,
            offset_micros: seq,
            kind,
        },
        receipt_start: start,
    }
}

fn overlapping() -> Vec<StreamEvent> {
    vec![
        event(1, 1, Request, None),
        event(2, 1, ResponseEndStarted, None),
        event(3, 3, Request, None),
        event(4, 3, ResponseHeadersStarted, None),
        event(5, 3, ResponseHeaders, Some(4)),
        event(6, 3, ResponsePartStarted, None),
        event(7, 1, ResponseEnd, Some(2)),
        event(8, 3, ResponsePart, Some(6)),
        event(9, 3, ResponsePartStarted, None),
        event(10, 3, ResponsePart, Some(9)),
        event(11, 3, ResponseEndStarted, None),
        event(12, 3, ResponseEnd, Some(11)),
    ]
}

fn admit_early() -> Result<(Arc<SequenceRuntime>, SequenceClaim)> {
    let runtime = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
    runtime.push_stream(overlapping(), true)?;
    let plan = runtime
        .plan_early_reply(3, ReplyOrder::ConcurrentRead)
        .unwrap();
    assert_eq!(plan.crossed, [1].into_iter().collect());
    let early = runtime.claim_early_reply(plan)?.unwrap();
    assert!(
        runtime
            .plan_early_reply(3, ReplyOrder::ConcurrentRead)
            .is_none()
    );
    Ok((runtime, early))
}

fn resultset() -> Output {
    let mut result = output();
    result.chunks.back_mut().unwrap().boundary = OutputBoundary::FramingEnd;
    result
}

#[tokio::test]
async fn concurrent_resultset_flushes_each_source_boundary_once() -> Result<()> {
    let (runtime, early) = admit_early()?;
    let mut writer = Writer::default();
    tokio::time::timeout(
        Duration::from_secs(1),
        deliver(&mut writer, &mut resultset(), Some(&early)),
    )
    .await??;
    assert_eq!(
        writer.flushes,
        [
            b"h1h2".to_vec(),
            b"h1h2a0a1".to_vec(),
            b"h1h2a0a1b".to_vec(),
            b"h1h2a0a1be".to_vec()
        ]
    );
    early.publish()?;
    assert_eq!(runtime.progress().matched, 0);
    let head = runtime.admit(1)?;
    head.wait_delivery(Instant::now() + Duration::from_secs(1))
        .await?;
    assert_eq!(runtime.expected().unwrap().sequence, 7);
    head.publish()?;
    assert!(early.complete());
    assert!(runtime.complete());
    Ok(())
}

#[tokio::test]
async fn failed_header_row_or_end_flush_has_no_early_receipt() -> Result<()> {
    for (failure, expected) in [(1, 3), (2, 6), (3, 9), (4, 11)] {
        let (runtime, early) = admit_early()?;
        let head = runtime.admit(1)?;
        head.wait_delivery(Instant::now() + Duration::from_secs(1))
            .await?;
        head.publish()?;
        let mut writer = Writer {
            fail_flush: Some(failure),
            ..Default::default()
        };
        assert!(
            tokio::time::timeout(
                Duration::from_secs(1),
                deliver(&mut writer, &mut resultset(), Some(&early))
            )
            .await?
            .is_err()
        );
        drop(early);
        assert!(runtime.failed());
        assert_eq!(runtime.expected().unwrap().sequence, expected);
    }
    Ok(())
}

#[test]
fn concurrent_reads_require_overlap_complete_output_and_clear_gates() -> Result<()> {
    let sequential = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
    sequential.push_stream(
        vec![
            event(1, 1, Request, None),
            event(2, 1, ResponseEndStarted, None),
            event(3, 1, ResponseEnd, Some(2)),
            event(4, 4, Request, None),
            event(5, 4, ResponseEndStarted, None),
            event(6, 4, ResponseEnd, Some(5)),
        ],
        true,
    )?;
    assert!(
        sequential
            .plan_early_reply(4, ReplyOrder::ConcurrentRead)
            .is_none()
    );

    let partial = SequenceRuntime::streaming_session(Some(Duration::ZERO), []);
    let mut events = overlapping();
    events.pop();
    partial.push_stream(events, false)?;
    assert!(
        partial
            .plan_early_reply(3, ReplyOrder::ConcurrentRead)
            .is_none()
    );

    let gated = SequenceRuntime::streaming_session(Some(Duration::ZERO), [8]);
    gated.push_stream(overlapping(), true)?;
    assert!(
        gated
            .plan_early_reply(3, ReplyOrder::ConcurrentRead)
            .is_none()
    );
    Ok(())
}

#[tokio::test]
async fn a_timer_registered_between_writes_gates_the_next_row() -> Result<()> {
    let (runtime, early) = admit_early()?;
    early.publish()?;
    let timer = runtime.hold_learned_timer(8).unwrap();
    let wait = early.wait_delivery(Instant::now() + Duration::from_secs(1));
    tokio::pin!(wait);
    assert!(futures_util::poll!(&mut wait).is_pending());
    drop(timer);
    wait.await?;
    assert_eq!(early.reserved_kind(), Some(ResponsePart));
    Ok(())
}

#[tokio::test]
async fn a_timer_at_the_recorded_receipt_allows_its_ordered_write_to_start() -> Result<()> {
    let (runtime, early) = admit_early()?;
    early.publish()?;
    let timer = runtime
        .register_source_timer(false, None, |_| Ok(8))?
        .unwrap();
    let head = runtime.admit(1)?;
    let deadline = Instant::now() + Duration::from_secs(1);
    head.wait_delivery(deadline).await?;
    head.publish()?;
    assert_eq!(runtime.expected().unwrap().sequence, 6);
    early.wait_delivery(deadline).await?;
    early.publish()?;
    assert_eq!(runtime.expected().unwrap().sequence, 8);
    drop(timer);
    assert_eq!(runtime.expected().unwrap().sequence, 9);
    early.wait_delivery(deadline).await?;
    early.publish()?;
    early.wait_delivery(deadline).await?;
    early.publish()?;
    assert!(runtime.complete());
    Ok(())
}
