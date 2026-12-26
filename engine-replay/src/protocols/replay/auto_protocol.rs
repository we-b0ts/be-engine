use anyhow::{Result, bail};
use tokio::net::TcpStream;
use traffic_protocol::Peer;

use super::ReplayProtocol;
use crate::detection::{DetectedProtocol, Detection, peek_protocol};

#[cfg(test)]
pub async fn detect(stream: &TcpStream) -> Result<Option<ReplayProtocol>> {
    detect_with_providers(stream, &crate::protocols::default_providers()).await
}

pub async fn detect_with_providers(
    stream: &TcpStream,
    providers: &crate::protocols::DependencyProviders,
) -> Result<Option<ReplayProtocol>> {
    let Some(detection) = peek_protocol(stream, Peer::Client, providers, None).await? else {
        return Ok(None);
    };
    let protocol = match detection {
        Detection::Match(DetectedProtocol::Http) => ReplayProtocol::Http,
        Detection::Match(DetectedProtocol::Tls) => ReplayProtocol::resolve("https", providers)?,
        Detection::Match(DetectedProtocol::Registered(protocol)) => {
            ReplayProtocol::registered(protocol)
        }
        Detection::NeedMore => {
            bail!("could not identify auto replay protocol within prefix limits")
        }
        Detection::NoMatch | Detection::Match(DetectedProtocol::Raw) => {
            bail!("auto replay target traffic is not a supported replay protocol")
        }
    };
    Ok(Some(protocol))
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::Duration;

    use super::*;

    #[tokio::test]
    async fn detects_protocol_from_runtime_traffic() {
        for (payload, expected) in [
            (b"*1\r\n$4\r\nPING\r\n".as_slice(), ReplayProtocol::Redis),
            (
                b"GET /resource HTTP/1.1\r\nHost: api.example.test\r\n\r\n".as_slice(),
                ReplayProtocol::Http,
            ),
            (b"\x16\x03\x01\x00\x01".as_slice(), ReplayProtocol::Https),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (server, _) = listener.accept().await.unwrap();
            client.write_all(payload).await.unwrap();

            assert_eq!(detect(&server).await.unwrap(), Some(expected));
        }
    }

    #[tokio::test]
    async fn idle_before_first_byte_does_not_consume_protocol_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let detection = tokio::spawn(async move { detect(&server).await });

        tokio::time::sleep(Duration::from_millis(1050)).await;
        client.write_all(b"*1\r\n$4\r\nPING\r\n").await.unwrap();

        assert_eq!(
            detection.await.unwrap().unwrap(),
            Some(ReplayProtocol::Redis)
        );
    }

    #[tokio::test]
    async fn eof_before_first_byte_is_a_clean_connection_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        drop(client);

        assert_eq!(detect(&server).await.unwrap(), None);
    }
}
