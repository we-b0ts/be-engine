//! Bounded, non-consuming TCP identification shared by both gateways.
use anyhow::Result;
use tokio::net::TcpStream;
use tokio::time::{Duration, Instant, sleep_until, timeout, timeout_at};
use traffic_engine_evidence::protocols::DependencyProviders;
use traffic_protocol::{Peer, Probe};

use super::{Detection, detect};

const MAX_SNIFF_BYTES: usize = 4096;
const RETRY_INTERVAL: Duration = Duration::from_millis(5);
const PREFIX_TIMEOUT: Duration = Duration::from_secs(1);

/// None means EOF. The time budget for a fragmented prefix begins when
/// activity is observed, independently of the optional initial idle budget.
pub async fn peek_protocol(
    stream: &TcpStream,
    peer: Peer,
    providers: &DependencyProviders,
    idle_timeout: Option<Duration>,
) -> Result<Option<Detection>> {
    peek(stream, idle_timeout, PREFIX_TIMEOUT, |bytes| {
        detect(Probe { peer, bytes }, providers)
    })
    .await
}

/// Check a forced plaintext route without running any other recognizer.
pub async fn peek_tls(stream: &TcpStream, idle_timeout: Duration) -> Result<bool> {
    let result = peek(stream, Some(idle_timeout), PREFIX_TIMEOUT, |bytes| {
        Ok(super::tls_prefix(bytes))
    })
    .await?;
    Ok(matches!(
        result,
        Some(Detection::Match(super::DetectedProtocol::Tls))
    ))
}

async fn peek(
    stream: &TcpStream,
    idle_timeout: Option<Duration>,
    prefix_timeout: Duration,
    mut classify: impl FnMut(&[u8]) -> Result<Detection>,
) -> Result<Option<Detection>> {
    let mut buffer = vec![0_u8; MAX_SNIFF_BYTES];
    let initial = stream.peek(&mut buffer);
    let mut len = if let Some(wait) = idle_timeout {
        match timeout(wait, initial).await {
            Ok(result) => result?,
            Err(_) => return Ok(Some(Detection::NeedMore)),
        }
    } else {
        initial.await?
    };
    let deadline = Instant::now() + prefix_timeout;
    let mut observed = 0;
    loop {
        if len == 0 {
            return Ok(None);
        }
        // A peek leaves the socket readable even when nothing new arrived.
        if len != observed {
            let detection = classify(&buffer[..len])?;
            if detection != Detection::NeedMore || len == MAX_SNIFF_BYTES {
                return Ok(Some(detection));
            }
            observed = len;
        }
        if Instant::now() >= deadline {
            return Ok(Some(Detection::NeedMore));
        }
        let next = (Instant::now() + RETRY_INTERVAL).min(deadline);
        sleep_until(next).await;
        match timeout_at(deadline, stream.peek(&mut buffer)).await {
            Ok(result) => len = result?,
            Err(_) => return Ok(Some(Detection::NeedMore)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[tokio::test]
    async fn probes_only_changed_prefixes_without_consuming_bytes() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let mut client = TcpStream::connect(listener.local_addr()?).await?;
        let (mut server, _) = listener.accept().await?;
        client.write_all(b"x").await?;
        let mut lengths = Vec::new();
        let detection = peek(&server, None, Duration::from_millis(30), |bytes| {
            lengths.push(bytes.len());
            Ok(Detection::NeedMore)
        })
        .await?;
        assert_eq!(detection, Some(Detection::NeedMore));
        assert_eq!(lengths, vec![1]);
        client.write_all(b"y").await?;
        let detection = peek(&server, None, Duration::from_secs(1), |bytes| {
            Ok(if bytes == b"xy" {
                Detection::NoMatch
            } else {
                Detection::NeedMore
            })
        })
        .await?;
        assert_eq!(detection, Some(Detection::NoMatch));
        let mut bytes = [0; 2];
        server.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"xy");
        Ok(())
    }
}
