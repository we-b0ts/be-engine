//! Exercise a rolling Session inventory with identical request structures.
//! Keep registration, request/receipt handling and retirement separately visible.

use super::*;
use std::time::{Duration, Instant};

#[derive(Default)]
struct Measurements {
    prepare: Duration,
    deliver: Duration,
    retire: Duration,
}

async fn replay(requests: usize, depth: usize, lanes: usize) -> Result<Measurements> {
    const BATCH: usize = 64;
    let lanes: Vec<_> = (0..lanes)
        .map(|lane| format!("connection-{lane}"))
        .collect();
    let mut inventory = ExchangeInventory::<PermissiveValues>::default();
    inventory.enable_streaming()?;
    let runtime = SequenceRuntime::streaming_session(None, []);
    inventory
        .lifecycle
        .sequence
        .attach_run(SequenceBinding::streaming_session(runtime.clone()));
    let mut elapsed = Measurements::default();
    let sequence = |index: usize| (2 * index + 1) as u64;
    let value = |index: usize| ["read", "write", "check"][index % 3];
    let mut loaded = 0;
    for begin in (0..requests).step_by(BATCH) {
        let end = (begin + BATCH).min(requests);
        let limit = (begin + depth).min(requests);
        if loaded < limit {
            let start = Instant::now();
            let mut stream = Vec::with_capacity(2 * (limit - loaded));
            for index in loaded..limit {
                let seq = sequence(index);
                register_request(
                    &mut inventory,
                    seq,
                    seq,
                    value(index),
                    Some(&lanes[index % lanes.len()]),
                    "2026-01-01T00:00:00Z",
                )?;
                stream.push(event(seq, seq, EventKind::Request));
                stream.push(event(seq + 1, seq, EventKind::ResponseEnd));
            }
            inventory.seal();
            runtime.push_stream(stream, limit == requests)?;
            loaded = limit;
            elapsed.prepare += start.elapsed();
        }

        let start = Instant::now();
        for index in begin..end {
            let Selection::Matched(selected) = select_request(&inventory, value(index))? else {
                anyhow::bail!("no match for request {index}");
            };
            assert_eq!(selected.index as u64, sequence(index));
            assert_eq!(selected.comparison, 0);
            let ticket = inventory.claim(selected.index)?;
            ticket.wait_sequence_delivery().await?;
            ticket.try_publish_wire()?;
            assert!(matches!(
                inventory.finish(selected.index, &ticket, || Ok(())),
                Finish::Committed(())
            ));
        }
        elapsed.deliver += start.elapsed();

        let start = Instant::now();
        inventory.discard_completed(&runtime);
        elapsed.retire += start.elapsed();
        assert_eq!(inventory.exchanges.len(), loaded - end);
        assert_eq!(runtime.progress().matched, end * 2);
    }
    assert!(runtime.progress().complete);
    assert!(inventory.exchanges.is_empty());
    assert!(inventory.lane_ids.is_empty());
    Ok(elapsed)
}

#[tokio::test]
async fn replenishment_reclaims_completed_exchanges_without_losing_live_candidates() -> Result<()> {
    replay(321, 193, 7).await?;
    Ok(())
}

#[tokio::test]
#[ignore = "run in release mode to measure the Session exchange kernel"]
async fn measure_session_exchanges() -> Result<()> {
    const REQUESTS: usize = 16_384;
    for (depth, lanes) in [(192, 8), (2048, 1), (2048, 64)] {
        let Measurements {
            prepare,
            deliver,
            retire,
        } = replay(REQUESTS, depth, lanes).await?;
        let millis = |elapsed: Duration| elapsed.as_secs_f64() * 1e3;
        println!(
            "requests={REQUESTS} depth={depth} lanes={lanes} prepare_ms={:.3} deliver_ms={:.3} retire_ms={:.3} total_ms={:.3}",
            millis(prepare),
            millis(deliver),
            millis(retire),
            millis(prepare + deliver + retire)
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_completed_wire_write_keeps_its_slot_until_the_recorded_receipt_arrives() -> Result<()> {
    let mut inventory = ExchangeInventory::<PermissiveValues>::default();
    inventory.enable_streaming()?;
    let runtime = SequenceRuntime::streaming_session(None, []);
    inventory
        .lifecycle
        .sequence
        .attach_run(SequenceBinding::streaming_session(runtime.clone()));
    for sequence in [1, 3] {
        register_request(
            &mut inventory,
            sequence,
            sequence,
            "read",
            Some("shared"),
            "2026-01-01T00:00:00Z",
        )?;
    }
    inventory.seal();
    runtime.push_stream(
        vec![
            event(1, 1, EventKind::Request),
            event(2, 1, EventKind::ResponseEndStarted),
            event(3, 3, EventKind::Request),
            event(4, 3, EventKind::ResponseEnd),
        ],
        false,
    )?;
    for index in [1, 3] {
        let Selection::Matched(selected) = select_request(&inventory, "read")? else {
            anyhow::bail!("no match for Source sequence {index}");
        };
        assert_eq!(selected.index, index);
        let ticket = inventory.claim(index)?;
        ticket.wait_sequence_delivery().await?;
        ticket.try_publish_wire()?;
        assert!(matches!(
            inventory.finish(index, &ticket, || Ok(())),
            Finish::Committed(())
        ));
    }
    inventory.discard_completed(&runtime);
    assert!(inventory.exchanges.get(1).is_some());
    assert!(inventory.exchanges.get(3).is_none());
    assert_eq!(inventory.lane_ids.len(), 1);
    let mut receipt = event(5, 1, EventKind::ResponseEnd);
    receipt.receipt_start = Some(2);
    runtime.push_stream(vec![receipt], true)?;
    assert!(runtime.progress().complete);
    inventory.discard_completed(&runtime);
    assert!(inventory.exchanges.is_empty());
    assert!(inventory.lane_ids.is_empty());
    Ok(())
}
