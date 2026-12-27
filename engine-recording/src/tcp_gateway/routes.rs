//! Instance-local routing decisions, compiled before recording has side effects.
use std::collections::{BTreeMap, HashMap, HashSet};

use crate::config::TcpGatewayConfig;
use crate::protocols::{DependencyProtocol, DependencyProviders, HTTP};
use anyhow::{Context, Result, ensure};

use super::DetectedProtocol;

#[derive(Default, Debug)]
pub(crate) struct TcpRoutes {
    pub(super) candidates: Vec<traffic_protocol::RegisteredProtocol>,
    overrides: BTreeMap<u16, BTreeMap<String, DetectedProtocol>>,
    hints: BTreeMap<u16, DependencyProtocol>,
    plaintext: HashSet<DependencyProtocol>,
}

impl TcpRoutes {
    pub fn compile(gateway: &TcpGatewayConfig, providers: &DependencyProviders) -> Result<Self> {
        let config = &gateway.protocol_detection;
        let mut routes = Self::default();
        let mut configured = HashMap::new();
        for (name, ports) in &config.port_hints {
            let protocol = installed(providers, name.as_str())?;
            ensure!(
                protocol != HTTP,
                "use record_http and https_ports to configure HTTP capture"
            );
            ensure!(
                configured.insert(protocol, ports.as_slice()).is_none(),
                "duplicate TCP port hints for {}",
                protocol.as_str()
            );
        }
        for entry in providers.registrations() {
            let protocol = entry.kind;
            if (protocol == HTTP && gateway.record_http) || (protocol != HTTP && config.enabled) {
                routes.candidates.push(entry.clone());
            }
            let detection = entry.provider.tcp_detection();
            if detection.reject_initial_tls {
                routes.plaintext.insert(protocol);
            }
            let ports = configured
                .get(&protocol)
                .copied()
                .unwrap_or(detection.default_ports);
            for &port in ports {
                ensure!(port != 0, "invalid TCP port hint for {}", protocol.as_str());
                if let Some(first) = routes.hints.insert(port, protocol) {
                    anyhow::bail!(
                        "conflicting TCP port hint {port} for {} and {}",
                        first.as_str(),
                        protocol.as_str()
                    );
                }
            }
        }
        if !config.enabled {
            routes.hints.clear();
        }
        for rule in &config.overrides {
            let host = rule.host.trim_end_matches('.');
            ensure!(
                rule.port != 0 && !host.is_empty() && !host.chars().any(char::is_whitespace),
                "invalid TCP override for {:?}:{}",
                rule.host,
                rule.port
            );
            let protocol = match rule.protocol.as_str() {
                "raw" => DetectedProtocol::Raw,
                name => match installed(providers, name)? {
                    HTTP => {
                        ensure!(gateway.record_http, "HTTP override requires record_http");
                        if name == "https" {
                            ensure!(
                                gateway.mitm_https
                                    && (gateway.https_ports.is_empty()
                                        || gateway.https_ports.contains(&rule.port)),
                                "HTTPS override requires MITM enabled on port {}",
                                rule.port
                            );
                            DetectedProtocol::Tls
                        } else {
                            DetectedProtocol::Registered(HTTP)
                        }
                    }
                    other => DetectedProtocol::Registered(other),
                },
            };
            let hosts = routes.overrides.entry(rule.port).or_default();
            ensure!(
                hosts.insert(host.to_ascii_lowercase(), protocol).is_none(),
                "duplicate TCP override for {host}:{}",
                rule.port
            );
        }
        Ok(routes)
    }

    pub fn exact(&self, host: &str, port: u16) -> Option<DetectedProtocol> {
        let hosts = self.overrides.get(&port)?;
        let host = host.trim_end_matches('.');
        if host.bytes().any(|b| b.is_ascii_uppercase()) {
            hosts.get(&host.to_ascii_lowercase()).copied()
        } else {
            hosts.get(host).copied()
        }
    }

    pub fn hint(&self, port: u16) -> Option<DependencyProtocol> {
        self.hints.get(&port).copied()
    }

    pub fn rejects_tls(&self, protocol: DependencyProtocol) -> bool {
        self.plaintext.contains(&protocol)
    }
}

fn installed(providers: &DependencyProviders, name: &str) -> Result<DependencyProtocol> {
    let entry = providers
        .by_name(name)
        .with_context(|| format!("TCP protocol {name:?} is not installed"))?;
    ensure!(
        entry.kind == HTTP || entry.provider.native_protocol().is_some(),
        "TCP protocol {name:?} does not support native recording"
    );
    Ok(entry.kind)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TcpProtocolOverrideConfig;
    use crate::protocols::{MYSQL, REDIS, default_providers};

    fn rule(protocol: &str) -> TcpProtocolOverrideConfig {
        TcpProtocolOverrideConfig {
            host: "cache.service".into(),
            port: 6379,
            protocol: protocol.into(),
        }
    }

    #[test]
    fn provider_defaults_can_be_replaced_or_suppressed_independently() -> Result<()> {
        let providers = default_providers();
        let mut gateway = TcpGatewayConfig::default();
        let redis = REDIS;
        let routes = TcpRoutes::compile(&gateway, &providers)?;
        assert_eq!(routes.hint(6379), Some(redis));
        assert!(routes.rejects_tls(redis));
        assert!(!routes.rejects_tls(MYSQL));
        gateway
            .protocol_detection
            .port_hints
            .insert("redis".into(), vec![6380]);
        let different = TcpRoutes::compile(&gateway, &providers)?;
        assert_eq!(different.hint(6379), None);
        assert_eq!(different.hint(6380), Some(redis));
        gateway
            .protocol_detection
            .port_hints
            .insert("redis".into(), vec![]);
        let suppressed = TcpRoutes::compile(&gateway, &providers)?;
        assert_eq!(suppressed.hint(6379), None);
        assert_eq!(routes.hint(6379), Some(redis));
        Ok(())
    }

    #[test]
    fn explicit_routes_remain_authoritative_without_sniffing() -> Result<()> {
        let providers = default_providers();
        let mut gateway = TcpGatewayConfig::default();
        gateway.protocol_detection.enabled = false;
        gateway.protocol_detection.overrides.push(rule("mysql"));
        let routes = TcpRoutes::compile(&gateway, &providers)?;
        assert_eq!(routes.hint(6379), None);
        assert_eq!(
            routes.exact("CACHE.Service.", 6379),
            Some(DetectedProtocol::Registered(MYSQL))
        );
        assert_eq!(routes.exact("cache.service", 6380), None);
        gateway
            .protocol_detection
            .overrides
            .push(TcpProtocolOverrideConfig {
                host: "CACHE.Service.".into(),
                ..rule("raw")
            });
        assert!(
            TcpRoutes::compile(&gateway, &providers)
                .unwrap_err()
                .to_string()
                .contains("duplicate")
        );
        Ok(())
    }

    #[test]
    fn conflicting_hints_invalid_endpoints_and_missing_providers_fail_at_startup() {
        let providers = default_providers();
        for (name, ports) in [
            ("mysql", vec![6379]),
            ("redis", vec![0]),
            ("redis", vec![42, 42]),
            ("uninstalled", vec![]),
        ] {
            let mut gateway = TcpGatewayConfig::default();
            gateway
                .protocol_detection
                .port_hints
                .insert(name.into(), ports);
            assert!(TcpRoutes::compile(&gateway, &providers).is_err(), "{name}");
        }
        for invalid in [
            rule("uninstalled"),
            TcpProtocolOverrideConfig {
                port: 0,
                ..rule("redis")
            },
            TcpProtocolOverrideConfig {
                host: ".".into(),
                ..rule("redis")
            },
        ] {
            let mut gateway = TcpGatewayConfig::default();
            gateway.protocol_detection.overrides.push(invalid);
            assert!(TcpRoutes::compile(&gateway, &providers).is_err());
        }
    }

    #[test]
    fn sniffing_is_limited_to_enabled_capture_facilities() -> Result<()> {
        let providers = default_providers();
        for (enabled, record_http) in [(true, true), (true, false), (false, true), (false, false)] {
            let mut gateway = TcpGatewayConfig {
                record_http,
                ..Default::default()
            };
            gateway.protocol_detection.enabled = enabled;
            let routes = TcpRoutes::compile(&gateway, &providers)?;
            for (bytes, expected, active) in [
                (b"*1\r\n$4\r\nPING\r\n".as_slice(), REDIS, enabled),
                (b"GET / HTTP/1.1\r\n".as_slice(), HTTP, record_http),
            ] {
                let probe = traffic_protocol::Probe {
                    peer: traffic_protocol::Peer::Client,
                    bytes,
                };
                let detected = traffic_protocol::recognize(&routes.candidates, probe)?;
                assert_eq!(
                    detected == traffic_protocol::Detection::Match(expected),
                    active
                );
            }
        }
        Ok(())
    }
}
