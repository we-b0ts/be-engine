use super::*;

#[tokio::test]
async fn inferred_decision_log_records_confirmed_wakes_and_live_cancellations() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::AsyncReadExt;

    let mut fixture = Fixture::for_session(
        vec![],
        &[
            (10, 0, EventKind::SessionSourceStart),
            (20, 20, EventKind::Request),
            (30, 20, EventKind::ResponseEnd),
            (50, 0, EventKind::SessionStop),
        ],
    )
    .await;
    let report = fixture._dir.path().join("reports/replay-report.json");
    fixture
        .runtime
        .state
        .lock()
        .await
        .session_events
        .as_mut()
        .unwrap()
        .prepare_evidence(&report)
        .await?;
    let path = report.with_file_name("replay-report-inferred-timers.jsonl");
    assert_eq!(
        std::fs::metadata(&path)?.permissions().mode() & 0o777,
        0o600
    );
    fixture.sequence.commit_driver(10)?;
    fixture.register_delay("unconfirmed", 1, Some(1)).await;
    assert_eq!(fixture.outcome().await, Outcome::Wake);
    fixture.client.get_mut().shutdown().await?;
    assert!(matches!(fixture.outcome().await, Outcome::Error { .. }));
    drop(fixture.replace_client().await);
    assert!(std::fs::read(&path)?.is_empty());

    for consumed in 1..=33 {
        fixture.register_delay("confirmed", consumed, Some(1)).await;
        assert_eq!(fixture.outcome().await, Outcome::Wake);
        write_frame(fixture.client.get_mut(), &Completion::End).await?;
        let mut eof = Vec::new();
        timeout(Duration::from_secs(2), fixture.client.read_to_end(&mut eof)).await??;
        assert!(eof.is_empty());
        drop(fixture.replace_client().await);
    }
    fixture.register_delay("cancelled", 0, Some(u64::MAX)).await;
    fixture.client.get_mut().shutdown().await?;
    let mut eof = Vec::new();
    timeout(Duration::from_secs(2), fixture.client.read_to_end(&mut eof)).await??;
    assert!(eof.is_empty());
    let read_rows = || -> Result<Vec<serde_json::Value>> {
        Ok(std::fs::read_to_string(&path)?
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?)
    };
    let rows = read_rows()?;
    assert_eq!(rows.len(), 34);
    for (index, row) in rows[..33].iter().enumerate() {
        assert_eq!(
            *row,
            serde_json::json!({"site":"confirmed", "stream":"sse", "occurrence":1,
            "consumed_through": index+1, "wake_at":20,
            "wake_window":{"earliest_offset_micros":0,"latest_offset_micros":10021}})
        );
    }
    assert_eq!(
        rows[33],
        serde_json::json!({"site":"cancelled","stream":"sse","occurrence":1,
        "consumed_through":0,"cancelled":{"after_seq":10,"before_seq":20}})
    );

    drop(fixture.replace_client().await);
    fixture.register_delay("aborted", 0, Some(1)).await;
    assert_eq!(fixture.outcome().await, Outcome::Wake);
    fixture
        .runtime
        .state
        .lock()
        .await
        .session_events
        .as_mut()
        .unwrap()
        .fail_engine(Some(20), "fixture failed");
    write_frame(fixture.client.get_mut(), &Completion::End).await?;
    timeout(Duration::from_secs(2), fixture.client.read_to_end(&mut eof)).await??;
    assert_eq!(read_rows()?, rows);
    Ok(())
}
