//! Control polling order and elapsed time independently of the socket scheduler.
use super::*;
use crate::replay::admission::request::{DependencyRequestAdapter, execute};
use tokio::time::Instant;
use traffic_engine_replay::replay::native::request::{Request, RequestAdmission};
use traffic_protocol::connection::RecordedInput;

async fn publishes() -> Result<(Fixture, Request, Request)> {
    let fixture = Fixture::load(true).await?;
    let lane = Uuid::new_v4();
    let mut later = exchange(
        lane,
        "PUBLISH",
        &["items", r#"{"item":"b"}"#],
        b":2\r\n",
        "integer",
    );
    later.0["sequence"] = json!(2);
    later.1 = ProtocolRef::connection("redis", lane, 2);
    fixture
        .install(vec![
            exchange(
                lane,
                "PUBLISH",
                &["items", r#"{"item":"a"}"#],
                b":1\r\n",
                "integer",
            ),
            later,
        ])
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
    let (a, b) = (request(1), request(4));
    drop(state);
    Ok((fixture, a, b))
}

#[tokio::test(start_paused = true)]
async fn the_better_request_claims_the_head_immediately_when_the_other_wakes_first() -> Result<()> {
    let (fixture, mut a, mut b) = publishes().await?;
    let start = Instant::now();
    let limit = start + Duration::from_secs(2);
    let state = &fixture.runtime.state;
    let mut early = Box::pin(execute(state, &mut b, limit));
    assert!(futures_util::poll!(&mut early).is_pending());
    tokio::time::advance(Duration::from_millis(1)).await;
    let matched = execute(state, &mut a, limit).await?;
    assert_eq!(matched.index, 1);
    assert_eq!(Instant::now() - start, Duration::from_millis(1));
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
    for ms in 1..=5 {
        tokio::time::advance(Duration::from_millis(1)).await;
        fixture.timeline.wake_requests();
        assert!(futures_util::poll!(&mut early).is_pending(), "at {ms} ms");
    }
    drop(observed.pending.take());
    let matched = early.await?;
    assert_eq!(matched.index, 1);
    assert_eq!(Instant::now() - start, Duration::from_millis(5));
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
    assert_eq!(Instant::now() - start, Duration::from_millis(5));
    Ok(())
}
