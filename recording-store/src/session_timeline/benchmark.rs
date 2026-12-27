//! Profile the sequential readers with an immutable, warm local Session journal.
use super::*;
use crate::writer::tests::write_session_manifest;
use std::{io::Write, time::Instant};
use traffic_model::{
    observation::{RequestObservation, RequestScope, timer::TimerTransition},
    recording::LedgerFileIdentity,
};
use uuid::Uuid;

#[test]
#[ignore = "release profile benchmark for the three sequential Session readers"]
fn measure_session_timeline() -> Result<()> {
    const EXCHANGES: u64 = 250_000;
    for timers in [false, true] {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let mut rows = Vec::with_capacity(48 << 20);
        let mut n = 0_u64;
        let mut row = |kind: &str| -> Result<u64> {
            n += 1;
            writeln!(rows, "{n}\t{}\t{kind}", n * 100)?;
            Ok(n)
        };
        row("source_start")?;
        row("ready")?;
        let mut timer_count = 0;
        for i in 1..=EXCHANGES {
            let request = row("capture_started\truntime\t-\t-")?;
            row(&format!("wire_output_started\t{request}\theaders"))?;
            row(&format!("wire_output\t{request}\theaders"))?;
            row(&format!("wire_output\t{request}\tend"))?;
            if timers && i % 100 == 0 {
                for transition in [TimerTransition::Register, TimerTransition::Wake] {
                    let timer = SourceTimerEvent {
                        context: RequestObservation {
                            scope: RequestScope::Process,
                            task_id: Uuid::from_u128(1),
                            operation_id: Uuid::from_u128(u128::from(i)),
                        },
                        site: "worker".into(),
                        stream: "poll".into(),
                        occurrence: i / 100,
                        transition,
                    };
                    row(&format!(
                        "{SOURCE_TIMER_KIND}\t{}",
                        serde_json::to_string(&timer)?
                    ))?;
                    timer_count += 1;
                }
            }
        }
        row("stop")?;
        row("source_exit\t0")?;
        std::fs::write(root.join(session::FILE), &rows)?;
        let identity = LedgerFileIdentity {
            path: session::FILE.into(),
            length: rows.len() as u64,
            sha256: crate::source::digest(&rows),
            chunk_root: None,
        };
        drop(rows);
        write_session_manifest(root, Uuid::new_v4(), Uuid::new_v4(), vec![identity])?;

        let start = Instant::now();
        let expected = Some(timer_count);
        let seen = timers_for_replay(root, expected)?
            .try_fold(0, |count, event| event.map(|_| count + 1))?;
        assert_eq!(seen, timer_count);
        let indexed = Instant::now();
        let timeline = read_for_replay_with_anchors(root, HashSet::new(), expected)?.try_fold(
            0,
            |count, event| {
                event.map(|e| {
                    std::hint::black_box(e);
                    count + 1
                })
            },
        )?;
        assert_eq!(timeline, n);
        let scanned = Instant::now();
        // SAFETY: this private temporary recording is sealed until all readers drop.
        let primary = unsafe { session::read_for_replay(root)? }
            .try_fold(0, |count, event| event.map(|_| count + 1))?;
        assert_eq!(primary, 4);
        let end = Instant::now();
        let ms = |from, to: Instant| to.duration_since(from).as_secs_f64() * 1000.;
        println!(
            "rows={n} timers={timer_count} timer_ms={:.3} timeline_ms={:.3} primary_ms={:.3} total_ms={:.3}",
            ms(start, indexed),
            ms(indexed, scanned),
            ms(scanned, end),
            ms(start, end)
        );
    }
    Ok(())
}
