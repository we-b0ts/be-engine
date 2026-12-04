use std::future::{pending, ready};

use super::*;

const TTL: Duration = Duration::from_secs(60);

#[tokio::test(start_paused = true)]
async fn backend_errors_retry_and_success_restores_the_regular_renewal_schedule() {
    let started = Instant::now();
    let mut replies = [
        Err(AdmissionError::backend(std::io::Error::other(
            "disconnected",
        ))),
        Err(AdmissionError::Timeout),
        Ok(true),
        Ok(false),
    ]
    .into_iter();
    let mut attempts = Vec::new();
    let error = wait_for_loss(started, TTL, || {
        attempts.push(started.elapsed().as_secs());
        ready(replies.next().unwrap())
    })
    .await;

    assert_eq!(attempts, [20, 21, 22, 42]);
    assert!(error.to_string().contains("Redis rejected renewal"));
}

#[tokio::test(start_paused = true)]
async fn persistent_errors_stop_at_the_last_confirmed_deadline() {
    let started = Instant::now();
    let mut last_attempt = Duration::ZERO;
    let error = wait_for_loss(started, TTL, || {
        last_attempt = started.elapsed();
        ready(Err(AdmissionError::backend(std::io::Error::other(
            "disconnected",
        ))))
    })
    .await;

    assert_eq!(started.elapsed(), TTL);
    assert_eq!(last_attempt, TTL - Duration::from_secs(1));
    assert!(
        error
            .to_string()
            .contains("expired without confirmed renewal")
    );
    assert!(error.to_string().contains("disconnected"));
}

#[tokio::test(start_paused = true)]
async fn a_stalled_renewal_cannot_extend_a_reservation() {
    let started = Instant::now();
    let error = wait_for_loss(started, TTL, pending).await;

    assert_eq!(started.elapsed(), TTL);
    assert!(
        error
            .to_string()
            .contains("expired without confirmed renewal")
    );
}

#[tokio::test(start_paused = true)]
async fn a_delayed_confirmation_uses_the_start_of_the_renewal_attempt() {
    let started = Instant::now();
    let mut attempts = Vec::new();
    let error = wait_for_loss(started, TTL, || {
        let elapsed = started.elapsed().as_secs();
        attempts.push(elapsed);
        async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(elapsed == 20)
        }
    })
    .await;

    assert_eq!(attempts, [20, 40]);
    assert!(error.to_string().contains("Redis rejected renewal"));
}
