use traffic_protocol::{Peer, Probe, ProtocolId, ProviderRegistry, RegisteredProtocol};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedProtocol {
    Tls,
    Registered(ProtocolId),
    Raw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detection {
    Match(DetectedProtocol),
    NeedMore,
    NoMatch,
}

mod peek;
pub use peek::{peek_protocol, peek_tls};

pub fn detect_client_protocol_with(
    bytes: &[u8],
    providers: &ProviderRegistry,
) -> anyhow::Result<Detection> {
    detect(
        Probe {
            peer: Peer::Client,
            bytes,
        },
        providers.registrations(),
    )
}

pub fn detect_server_protocol_with(
    bytes: &[u8],
    providers: &ProviderRegistry,
) -> anyhow::Result<Detection> {
    detect(
        Probe {
            peer: Peer::Server,
            bytes,
        },
        providers.registrations(),
    )
}

fn detect(probe: Probe<'_>, providers: &[RegisteredProtocol]) -> anyhow::Result<Detection> {
    use traffic_protocol::Detection as Native;
    let recognition = traffic_protocol::recognize(providers, probe)?;
    if let Native::Match(protocol) = recognition {
        return Ok(Detection::Match(DetectedProtocol::Registered(protocol)));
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
        let mut providers = ProviderRegistry::default();
        providers.register(Arc::new(Always("one")))?;
        providers.register(Arc::new(Always("two")))?;
        for peer in [Peer::Client, Peer::Server] {
            let error = detect(
                Probe {
                    peer,
                    bytes: b"private-data",
                },
                providers.registrations(),
            )
            .unwrap_err()
            .to_string();
            assert!(error.contains("one") && error.contains("two"), "{error}");
            assert!(!error.contains("private-data"));
        }
        Ok(())
    }
}
