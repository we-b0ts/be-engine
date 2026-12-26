use traffic_engine_evidence::protocols::{DependencyProtocol, DependencyProviders};
use traffic_protocol::{Peer, Probe};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedProtocol {
    Http,
    Tls,
    Registered(DependencyProtocol),
    Raw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detection {
    Match(DetectedProtocol),
    NeedMore,
    NoMatch,
}

mod peek;
mod routes;
pub use peek::{peek_protocol, peek_tls};
pub use routes::TcpRoutes;

#[cfg(test)]
pub fn detect_client_protocol(bytes: &[u8]) -> Detection {
    detect_client_protocol_with(
        bytes,
        &traffic_engine_evidence::protocols::default_providers(),
    )
    .unwrap()
}

pub fn detect_client_protocol_with(
    bytes: &[u8],
    providers: &DependencyProviders,
) -> anyhow::Result<Detection> {
    detect(
        Probe {
            peer: Peer::Client,
            bytes,
        },
        providers,
    )
}

pub fn detect_server_protocol_with(
    bytes: &[u8],
    providers: &DependencyProviders,
) -> anyhow::Result<Detection> {
    detect(
        Probe {
            peer: Peer::Server,
            bytes,
        },
        providers,
    )
}

fn detect(probe: Probe<'_>, providers: &DependencyProviders) -> anyhow::Result<Detection> {
    use traffic_protocol::Detection as Native;
    let recognition = providers.recognize(probe)?;
    if let Native::Match(protocol) = recognition {
        return Ok(Detection::Match(match protocol {
            DependencyProtocol::Http => DetectedProtocol::Http,
            other => DetectedProtocol::Registered(other),
        }));
    }
    let fallback = if probe.peer == Peer::Client {
        tls_prefix(probe.bytes)
    } else {
        Detection::NoMatch
    };
    Ok(
        if fallback == Detection::NoMatch && recognition == Native::NeedMore {
            Detection::NeedMore
        } else {
            fallback
        },
    )
}

fn tls_prefix(bytes: &[u8]) -> Detection {
    match bytes {
        [] | [0x16] | [0x16, 0x03] => Detection::NeedMore,
        [0x16, 0x03, 0..=4, ..] => Detection::Match(DetectedProtocol::Tls),
        _ => Detection::NoMatch,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_registered_client_protocols() {
        assert_eq!(
            detect_client_protocol(b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n"),
            Detection::Match(DetectedProtocol::Registered(DependencyProtocol::Redis))
        );
        assert_eq!(
            detect_client_protocol(b"GET /items HTTP/1.1\r\n"),
            Detection::Match(DetectedProtocol::Http)
        );
        assert_eq!(
            detect_client_protocol(b"GET /items\r\n"),
            Detection::NoMatch
        );
    }

    #[test]
    fn absent_protocol_implementations_have_no_native_recognition() {
        for bytes in [b"get key\r\n".as_slice(), &[0x80, 0x00], &[0xf1, 0xf1]] {
            assert_eq!(detect_client_protocol(bytes), Detection::NoMatch);
        }
    }

    #[test]
    fn fragmented_registered_commands_wait_for_their_native_prefix() {
        assert_eq!(
            detect_client_protocol(b"PROPFIND /items HTTP/1."),
            Detection::NeedMore
        );
        let redis = b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n";
        let command_prefix = b"*2\r\n$3\r\nGET\r\n".len();
        for end in 1..command_prefix {
            assert_eq!(detect_client_protocol(&redis[..end]), Detection::NeedMore);
        }
        for end in command_prefix..=redis.len() {
            assert_eq!(
                detect_client_protocol(&redis[..end]),
                Detection::Match(DetectedProtocol::Registered(DependencyProtocol::Redis))
            );
        }
    }
}

#[cfg(test)]
mod ambiguity {
    use super::*;
    use std::sync::Arc;
    use traffic_protocol::{DependencyProvider, Recognition, Session};

    struct Always(&'static str);

    impl DependencyProvider for Always {
        fn name(&self) -> &'static str {
            self.0
        }
        fn recognize(&self, _: Probe<'_>) -> Recognition {
            Recognition::Match
        }
        fn create_session(&self) -> anyhow::Result<Session> {
            unreachable!()
        }
    }

    #[test]
    fn competing_recognizers_fail_on_both_peers_without_dumping_payload() -> anyhow::Result<()> {
        let mut providers = DependencyProviders::default();
        providers.register(Arc::new(Always("one")))?;
        providers.register(Arc::new(Always("two")))?;
        for peer in [Peer::Client, Peer::Server] {
            let error = detect(
                Probe {
                    peer,
                    bytes: b"private-data",
                },
                &providers,
            )
            .unwrap_err()
            .to_string();
            assert!(error.contains("one") && error.contains("two"), "{error}");
            assert!(!error.contains("private-data"));
        }
        Ok(())
    }
}
