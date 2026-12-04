//! Renew one Session reservation while Redis can still confirm its ownership.

use std::{future::Future, time::Duration};

use anyhow::anyhow;
use brz_http_gateway::AdmissionError;
use tokio::time::{Instant, sleep_until, timeout_at};
use tracing::warn;

#[cfg(test)]
mod tests;

pub(super) async fn wait_for_loss<F>(
    confirmed_attempt: Instant,
    ttl: Duration,
    mut renew: impl FnMut() -> F,
) -> anyhow::Error
where
    F: Future<Output = Result<bool, AdmissionError>>,
{
    let interval = ttl / 3;
    let retry_interval = interval.min(Duration::from_secs(1));
    let mut deadline = confirmed_attempt + ttl;
    let mut next_attempt = confirmed_attempt + interval;
    let mut last_error = None;
    loop {
        sleep_until(next_attempt.min(deadline)).await;
        let started = Instant::now();
        if started >= deadline {
            break;
        }
        match timeout_at(deadline, renew()).await {
            Ok(Ok(true)) if Instant::now() < deadline => {
                // Redis calculates expiry from the time sent with the request.
                // Start our validity window before the call, not at its reply.
                deadline = started + ttl;
                next_attempt = started + interval;
                last_error = None;
            }
            Ok(Ok(false)) => {
                return anyhow!(
                    "Redis rejected renewal of the admitted session recording reservation"
                );
            }
            Ok(Err(error)) => {
                if last_error.is_none() {
                    warn!(%error, "session recorder reservation renewal failed; retrying within its confirmed lifetime");
                }
                last_error = Some(error);
                next_attempt = Instant::now() + retry_interval;
            }
            Ok(Ok(true)) | Err(_) => break,
        }
    }
    let expired = "admitted session recording reservation expired without confirmed renewal";
    match last_error {
        Some(error) => anyhow!("{expired}: {error}"),
        None => anyhow!("{expired}"),
    }
}
