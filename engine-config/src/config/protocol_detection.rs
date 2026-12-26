//! Authored protocol names remain owned by the document until resolved
//! against a concrete installation. They are never interned or leaked.
use std::{borrow::Borrow, collections::BTreeMap};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use traffic_protocol::ProviderRegistry;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(transparent)]
pub struct ProtocolName(String);

impl ProtocolName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for ProtocolName {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl From<&str> for ProtocolName {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct TcpProtocolDetectionConfig {
    pub enabled: bool,
    /// A supplied list replaces this provider's defaults. An explicit empty
    /// list disables its hints without disabling byte recognition.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub port_hints: BTreeMap<ProtocolName, Vec<u16>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub overrides: Vec<TcpProtocolOverrideConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TcpProtocolOverrideConfig {
    pub host: String,
    pub port: u16,
    pub protocol: ProtocolName,
}

impl Default for TcpProtocolDetectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            port_hints: BTreeMap::new(),
            overrides: Vec::new(),
        }
    }
}

impl TcpProtocolDetectionConfig {
    pub(super) fn is_default(&self) -> bool {
        self == &Self::default()
    }

    pub(super) fn validate_names<K: Copy + PartialEq>(
        &self,
        providers: &ProviderRegistry<K>,
    ) -> Result<()> {
        let names = self.port_hints.keys().chain(
            self.overrides
                .iter()
                .map(|rule| &rule.protocol)
                .filter(|name| name.as_str() != "raw"),
        );
        for name in names {
            ensure!(
                providers.by_name(name.as_str()).is_some(),
                "recorder.tcp_gateway.protocol_detection requires an installed {} protocol implementation",
                name.as_str()
            );
        }
        Ok(())
    }
}
