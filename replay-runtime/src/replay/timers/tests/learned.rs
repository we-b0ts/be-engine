use super::*;

#[tokio::test]
async fn learned_wakes_share_any_source_event_and_accept_late_registration_without_rewinding() {
    let learned = ["a", "b", "late"]
        .into_iter()
        .map(|site| {
            serde_json::json!({
                "site":site, "stream":"sse", "occurrence":1, "consumed_through":7, "wake_at":20
            })
        })
        .collect();
    let mut fixture = Fixture::for_session_with_decisions(
        vec![],
        learned,
        vec![],
        &[
            (10, 0, EventKind::SessionSourceStart),
            (20, 0, EventKind::SessionReady),
            (30, 0, EventKind::SessionStop),
        ],
    )
    .await;
    fixture.sequence.commit_driver(10).unwrap();
    fixture.register_delay("a", 7, Some(u64::MAX)).await;
    assert_eq!(fixture.outcome().await, Outcome::Wake);
    let mut a = fixture.replace_client().await;
    fixture.register_delay("b", 7, Some(u64::MAX)).await;
    assert_eq!(fixture.outcome().await, Outcome::Wake);
    write_frame(a.get_mut(), &Completion::End).await.unwrap();
    assert!(
        tokio::io::AsyncBufReadExt::fill_buf(&mut a)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(fixture.sequence.commit_driver(20).is_err());
    write_frame(fixture.client.get_mut(), &Completion::End)
        .await
        .unwrap();
    assert!(
        tokio::io::AsyncBufReadExt::fill_buf(&mut fixture.client)
            .await
            .unwrap()
            .is_empty()
    );
    fixture.sequence.commit_driver(20).unwrap();

    let _ = fixture.replace_client().await;
    fixture.register_delay("late", 6, Some(u64::MAX)).await;
    assert!(matches!(fixture.outcome().await, Outcome::Error { .. }));
    let _ = fixture.replace_client().await;
    fixture.register_delay("late", 7, Some(u64::MAX)).await;
    assert_eq!(fixture.outcome().await, Outcome::Wake);
    assert_eq!(fixture.sequence.progress().last_sequence, Some(20));
    write_frame(fixture.client.get_mut(), &Completion::End)
        .await
        .unwrap();
}

#[tokio::test]
async fn learned_cancellation_waits_for_peer_or_stop_and_explicit_checkpoint_takes_precedence() {
    let explicit = vec![serde_json::json!({
        "site":"manual", "stream":"sse", "occurrence":1, "consumed_through":0, "before_request":30
    })];
    let learned = ["cancelled", "manual"]
        .into_iter()
        .map(|site| {
            serde_json::json!({
                "site":site, "stream":"sse", "occurrence":1, "consumed_through":0,
                "cancelled":{"after_seq":10, "before_seq":30}
            })
        })
        .collect();
    let mut fixture = Fixture::for_session_with_decisions(
        explicit,
        learned,
        vec![],
        &[
            (10, 0, EventKind::SessionSourceStart),
            (30, 30, EventKind::Request),
            (40, 30, EventKind::ResponseEnd),
            (50, 0, EventKind::SessionStop),
        ],
    )
    .await;
    fixture.sequence.commit_driver(10).unwrap();
    fixture.register_delay("cancelled", 0, Some(0)).await;
    assert!(
        timeout(
            Duration::from_millis(20),
            read_frame::<Outcome>(&mut fixture.client)
        )
        .await
        .is_err()
    );
    let mut cancelled = fixture.replace_client().await;
    fixture.register("manual", 0).await;
    assert_eq!(fixture.outcome().await, Outcome::Wake);
    write_frame(fixture.client.get_mut(), &Completion::End)
        .await
        .unwrap();
    assert!(
        tokio::io::AsyncBufReadExt::fill_buf(&mut fixture.client)
            .await
            .unwrap()
            .is_empty()
    );
    let claim = fixture.sequence.admit(30).unwrap();
    claim
        .wait_delivery(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    claim.publish().unwrap();
    let stop =
        serde_json::from_value(serde_json::json!({"command":"session_commit", "sequence":50}))
            .unwrap();
    assert_eq!(
        session::control(&stop, fixture.runtime.state.clone()).await["ok"],
        true
    );
    assert_eq!(
        timeout(
            Duration::from_secs(2),
            read_frame::<Outcome>(&mut cancelled)
        )
        .await
        .unwrap()
        .unwrap(),
        Outcome::WallClock
    );
}

#[tokio::test]
async fn inferred_wake_windows_release_a_missing_request_before_the_old_wake() -> Result<()> {
    let row = |site| {
        serde_json::json!({
            "site": site, "stream": "sse", "occurrence": 1, "consumed_through": 0, "wake_at": 50_000,
        })
    };
    let mut saved = row("saved");
    saved["wake_window"] = serde_json::json!({
        "earliest_offset_micros": 20, "latest_offset_micros": 30_000,
    });
    let mut fixture = Fixture::for_session_with_decisions(
        vec![],
        vec![row("reviewed")],
        vec![row("legacy"), saved, row("reviewed"), row("old-sdk")],
        &[
            (10, 0, EventKind::SessionSourceStart),
            (20, 20, EventKind::Request),
            (30, 20, EventKind::ResponseEnd),
            (50_000, 0, EventKind::SessionStop),
        ],
    )
    .await;
    fixture.sequence.commit_driver(10)?;

    for (site, delay) in [("reviewed", Some(2)), ("old-sdk", None)] {
        fixture.register_delay(site, 0, delay).await;
        assert!(
            timeout(
                Duration::from_millis(30),
                read_frame::<Outcome>(&mut fixture.client)
            )
            .await
            .is_err()
        );
        drop(fixture.replace_client().await);
    }
    // The original wake was at 50_000. The first timer infers a window from
    // the live registration. The other uses its frozen window across attempts.
    for (site, delay) in [("legacy", 2), ("saved", 9_000_000)] {
        fixture.register_delay(site, 0, Some(delay)).await;
        assert_eq!(fixture.outcome().await, Outcome::Wake);
        assert_eq!(fixture.sequence.progress().last_sequence, Some(10));
        write_frame(fixture.client.get_mut(), &Completion::End).await?;
        drop(fixture.replace_client().await);
    }
    assert!(fixture.sequence.admit(20).is_ok());
    Ok(())
}
