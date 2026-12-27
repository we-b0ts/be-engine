//! Compare the decoded event cursor with the public materialized-byte cursor.
use super::*;
use std::{hint::black_box, time::Instant};

#[test]
fn flat_events_keep_real_line_numbers_and_fail_at_the_malformed_row() -> Result<()> {
    let file = tempfile::NamedTempFile::new()?;
    let raw = b"\n{\"id\":7}\r\n  \n{\"id\":9}\ninvalid\n";
    std::fs::write(file.path(), raw)?;
    let mut events = RecordStream::open(file.path())?;
    let mut materialized = RecordStream::open(file.path())?;
    for expected in [2, 4] {
        let (location, event) = events.next_event()?.context("event missing")?;
        assert_eq!(location.line, expected);
        let (source, bytes) = loop {
            let (row, bytes) = materialized.next()?.context("raw row missing")?;
            if row.line == expected {
                break (row, bytes);
            }
        };
        assert_eq!(location, source);
        assert_eq!(event, serde_json::from_slice::<Value>(bytes)?);
    }
    let error = events.next_event().unwrap_err();
    assert!(error.to_string().contains("line 5"));
    Ok(())
}

#[tokio::test]
#[ignore = "local release benchmark of already sealed compact rows"]
async fn measure_semantic_events() -> Result<()> {
    const ROWS: usize = 1024;
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let epoch = Uuid::new_v4();
    let mut ledger = LedgerFiles::initialize(root, epoch, epoch).await?;
    let mut files = JsonlWriterPool::new(JsonlBufferSettings {
        capacity: 4096,
        flush_interval: Duration::from_secs(30),
    });
    let owner = DependencyOwner::Case {
        origin_case_id: Uuid::new_v4(),
        task_instance: None,
    };
    let stamp = |sequence| RowStamp {
        sequence,
        offset_micros: sequence,
    };
    for i in 1..=ROWS as u64 {
        let row = json!({"recording_id": epoch, "capture":{"sequence":i,"process_epoch":epoch},
            "target_host":"example.test","target_port":3210,"outcome":{"kind":"response"},
            "capture_complete":true,"request":{"op":"read","n":i},"response":{"value":"x".repeat(4096)}
        });
        ledger
            .append_dependency(
                &mut files,
                row,
                &owner,
                RecordKind::Exchange,
                &RowLayout::default(),
                Some(stamp(2 * i - 1)),
                stamp(2 * i),
            )
            .await?;
    }
    ledger.seal(&mut files).await?;
    let path = crate::source::recording::dependency_path(root);
    let run = |direct| -> Result<f64> {
        let started = Instant::now();
        let mut source = RecordStream::open_for_replay(&path)?;
        let mut count = 0;
        loop {
            let value = if direct {
                let Some((_, event)) = source.next_event()? else {
                    break;
                };
                event
            } else {
                let Some((_, bytes)) = source.next()? else {
                    break;
                };
                serde_json::from_slice(bytes)?
            };
            count += 1;
            assert_eq!(value["request"]["n"], count);
            assert_eq!(value["response"]["value"].as_str().unwrap().len(), 4096);
            black_box(value);
        }
        assert_eq!(count, ROWS);
        Ok(started.elapsed().as_secs_f64() * 1e3)
    };
    let mut materialized = Vec::new();
    let mut direct = Vec::new();
    for round in 0..10 {
        for decoded in [round % 2 == 0, round % 2 != 0] {
            let elapsed = run(decoded)?;
            if round != 0 {
                if decoded {
                    direct.push(elapsed);
                } else {
                    materialized.push(elapsed);
                }
            }
        }
    }
    materialized.sort_by(f64::total_cmp);
    direct.sort_by(f64::total_cmp);
    println!(
        "rows={ROWS} materialized_ms={:.4} direct_ms={:.4}",
        materialized[4], direct[4]
    );
    Ok(())
}
