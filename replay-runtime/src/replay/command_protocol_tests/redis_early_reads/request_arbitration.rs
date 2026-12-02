//! Control polling order and elapsed time independently of the socket scheduler.
use super::*;
use crate::replay::admission::request::{DependencyRequestAdapter, execute};
use tokio::time::Instant;
use traffic_engine_replay::replay::native::request::{Request, RequestAdmission};
use traffic_protocol::connection::RecordedInput;

async fn publishes() -> Result<(Fixture, Request, Request)> {
    publishes_with_gap(0, None).await
}

async fn publishes_with_gap(
    gap_micros: u64,
    other_endpoint: Option<&str>,
) -> Result<(Fixture, Request, Request)> {
    let fixture = Fixture::load(true).await?;
    let lane = Uuid::new_v4();
    let mut later = exchange(
        lane,
        "PUBLISH",
        &["items", r#"{"item":"b"}"#],
        b":2\r\n",
        "integer",
    );
    if let Some(host) = other_endpoint {
        later.0["target_host"] = json!(host);
    }
    later.0["sequence"] = json!(2);
    later.1 = ProtocolRef::connection("redis", lane, 2);
    fixture
        .install_schedule(
            vec![
                exchange(
                    lane,
                    "PUBLISH",
                    &["items", r#"{"item":"a"}"#],
                    b":1\r\n",
                    "integer",
                ),
                later,
            ],
            |mut events| {
                for event in &mut events[3..] {
                    event.source.offset_micros += gap_micros;
                }
                events
            },
        )
        .await?;
    let state = fixture.runtime.state.lock().await;
    let request = |index| {
        let exchange = &state.native.core.exchanges[index];
        let RecordedInput::Request(message) = &exchange.native.input else {
            unreachable!()
        };
        Request {
            protocol: exchange.protocol,
            endpoint: exchange.native.endpoint.clone(),
            message: message.clone(),
            session: None,
            lane: None,
            request_session: None,
            session_owner: None,
            admission: RequestAdmission::Required,
            observed: chrono::Utc::now(),
            bytes: 20,
            diagnostics: Default::default(),
            fifo: None,
        }
    };
    let (a, mut b) = (request(1), request(4));
    b.endpoint = a.endpoint.clone();
    drop(state);
    Ok((fixture, a, b))
}

#[tokio::test(start_paused = true)]
async fn already_parked_exact_request_wins_without_a_later_source_candidate() -> Result<()> {
    let (fixture, mut a, mut b) = publishes_with_gap(30_000, Some("other-cache.internal")).await?;
    let state = &fixture.runtime.state;
    let start = Instant::now();
    let mut parked = {
        let mut state = state.lock().await;
        let mut observation = a.observe_once(&mut state);
        a.observe_pending(&state, &mut observation);
        observation
    };
    let mut competing = Box::pin(execute(state, &mut b, start + Duration::from_secs(2)));
    assert!(futures_util::poll!(&mut competing).is_pending());
    drop(parked.pending.take());
    assert_eq!(competing.await?.index, 1);
    assert_eq!(Instant::now(), start);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn exact_bytes_from_an_ineligible_transaction_cannot_hold_a_slot() -> Result<()> {
    let (fixture, mut a, mut b) = publishes_with_gap(30_000, Some("other-cache.internal")).await?;
    a.request_session = Some(traffic_protocol::connection::RequestSession {
        implicit_start_pending: true,
        ..Default::default()
    });
    let state = &fixture.runtime.state;
    let start = Instant::now();
    let _parked = {
        let mut state = state.lock().await;
        let mut observation = a.observe_once(&mut state);
        a.observe_pending(&state, &mut observation);
        observation
    };
    assert_eq!(
        execute(state, &mut b, start + Duration::from_secs(2))
            .await?
            .index,
        1
    );
    assert_eq!(Instant::now(), start);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_verified_later_match_waits_for_the_head_past_five_milliseconds() -> Result<()> {
    let (fixture, mut a, mut b) = publishes_with_gap(40_000, None).await?;
    let start = Instant::now();
    let limit = start + Duration::from_secs(2);
    let state = &fixture.runtime.state;
    let mut early = Box::pin(execute(state, &mut b, limit));
    assert!(futures_util::poll!(&mut early).is_pending());
    tokio::time::advance(Duration::from_millis(20)).await;
    assert!(futures_util::poll!(&mut early).is_pending());
    let matched = execute(state, &mut a, limit).await?;
    assert_eq!(matched.index, 1);
    assert_eq!(Instant::now() - start, Duration::from_millis(20));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn expiry_rechecks_parked_peers_and_cancellation_releases_the_original_match() -> Result<()> {
    let (fixture, mut a, mut b) = publishes().await?;
    let state = &fixture.runtime.state;
    let start = Instant::now();
    let mut observed = {
        let mut state = state.lock().await;
        let mut observed = a.observe_once(&mut state);
        a.observe_pending(&state, &mut observed);
        observed
    };
    let mut early = Box::pin(execute(state, &mut b, start + Duration::from_secs(2)));
    assert!(futures_util::poll!(&mut early).is_pending());
    for advance_ms in [1, 48, 1] {
        tokio::time::advance(Duration::from_millis(advance_ms)).await;
        fixture.timeline.wake_requests();
        assert!(futures_util::poll!(&mut early).is_pending());
    }
    drop(observed.pending.take());
    let matched = early.await?;
    assert_eq!(matched.index, 1);
    assert_eq!(Instant::now() - start, Duration::from_millis(50));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_lone_candidate_retries_once_at_the_shared_deadline() -> Result<()> {
    let (fixture, _, mut b) = publishes().await?;
    let start = Instant::now();
    let matched = execute(
        &fixture.runtime.state,
        &mut b,
        start + Duration::from_secs(2),
    )
    .await?;
    assert_eq!(matched.index, 1);
    assert_eq!(Instant::now() - start, Duration::from_millis(50));
    Ok(())
}
