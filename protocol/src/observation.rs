//! Native traffic observations projected into framework-owned aggregation.
use serde_json::Value;
use std::collections::BTreeMap;

pub mod termination;

pub struct TrafficInteraction {
    pub protocol: String,
    pub endpoint: Option<String>,
    pub operation: String,
}

/// Minimal, displayable projection for the Case dependency list. Providers
/// may include setup and control events even when they are excluded from
/// business interaction counts. No payloads are needed to select a target.
pub struct CaseTarget {
    pub protocol: String,
    pub endpoint: crate::connection::Endpoint,
    pub operation: Option<String>,
    pub position: Option<CasePosition>,
}

/// Optional selector for drill-down within one target, independent of
/// Replay's complete native reference and finite consumption rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct CasePosition {
    pub connection_id: uuid::Uuid,
    pub sequence: u64,
}

impl CaseTarget {
    pub fn from_interaction(interaction: TrafficInteraction) -> Option<Self> {
        let endpoint = crate::connection::endpoint_from_addr(interaction.endpoint.as_deref()?)?;
        Some(Self {
            protocol: interaction.protocol,
            endpoint,
            operation: Some(interaction.operation),
            position: None,
        })
    }

    /// Shared projection for providers with target_host and target_port.
    /// Only a request event with a provider-declared sequence field can
    /// participate in an exact connection lookup.
    pub fn from_command(
        protocol: &str,
        event: &Value,
        sequence_field: Option<&str>,
    ) -> Option<Self> {
        let endpoint = crate::connection::Endpoint {
            host: normalize_host(event["target_host"].as_str()?),
            port: u16::try_from(event["target_port"].as_u64()?).ok()?,
        };
        let position = sequence_field.and_then(|name| {
            Some(CasePosition {
                connection_id: event["connection_id"].as_str()?.parse().ok()?,
                sequence: event[name].as_u64()?,
            })
        });
        Some(Self {
            protocol: protocol.into(),
            endpoint,
            operation: event["command"]
                .as_str()
                .or_else(|| event["method"].as_str())
                .map(str::to_owned),
            position,
        })
    }
}

pub trait NativeSummary: Send + Sync {
    fn observe(&mut self, event: &Value, endpoint: Option<&str>);
    fn value(&self) -> Value;
}

pub trait RecordingSummary: Send {
    fn observe(&mut self, event: &Value);
    fn finish(self: Box<Self>) -> anyhow::Result<BTreeMap<String, Value>>;
}

#[derive(Default)]
pub struct NativeSummaries {
    pub(crate) values: BTreeMap<String, Box<dyn NativeSummary>>,
}

impl NativeSummaries {
    pub fn snapshot(&self) -> BTreeMap<String, Value> {
        self.values
            .iter()
            .map(|(name, summary)| (name.clone(), summary.value()))
            .collect()
    }
}
impl std::fmt::Debug for NativeSummaries {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_set().entries(self.values.keys()).finish()
    }
}

pub fn format_endpoint(host: &str, port: u16) -> String {
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
pub fn normalize_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}
pub fn normalize_endpoint(value: &str) -> Option<String> {
    let authority = value.parse::<http::uri::Authority>().ok()?;
    Some(format_endpoint(authority.host(), authority.port_u16()?))
}
pub fn optional_endpoint(
    host: Option<&str>,
    port: Option<u16>,
    fallback: Option<&str>,
) -> Option<String> {
    host.zip(port)
        .map(|(host, port)| format_endpoint(host, port))
        .or_else(|| fallback.and_then(normalize_endpoint))
}
