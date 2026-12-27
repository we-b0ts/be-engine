//! Read primary identity, version and clocks without a Target transport.
mod identity;
use crate::protocol_contract::{
    NativeProtocolVersion, ProtocolContract, ProtocolKind, ProtocolRole,
};
use anyhow::Result;
pub use identity::ApiIdentity;
use serde::{Deserialize, Serialize};

#[cfg(test)]
mod tests;

pub enum PrimaryProtocol {
    Http(HttpPrimary),
}

#[derive(Deserialize)]
struct Metadata {
    method: String,
    uri: String,
    #[serde(default)]
    api_pattern: Option<String>,
    #[serde(default)]
    timestamp: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    interaction: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    protocol_version: Option<String>,
    #[serde(default)]
    frame: Option<serde::de::IgnoredAny>,
}

impl PrimaryProtocol {
    pub fn from_recorded(bytes: &[u8]) -> Result<Self> {
        Self::from_metadata(serde_json::from_slice(bytes)?)
    }

    pub fn from_request(request: &crate::request_headers::ReplayRequest<'_>) -> Result<Self> {
        Self::from_metadata(Metadata::deserialize(request.as_value())?)
    }

    fn from_metadata(metadata: Metadata) -> Result<Self> {
        let version =
            crate::protocol_contract::primary_version(metadata.protocol_version.as_deref())?;
        match (version, metadata.frame.is_some()) {
            (NativeProtocolVersion::Http, false) => {
                Ok(Self::Http(HttpPrimary::from_metadata(metadata)?))
            }
            (NativeProtocolVersion::Motan1 | NativeProtocolVersion::Motan2, _) => {
                anyhow::bail!("Motan primary execution has no installed protocol implementation")
            }
            _ => anyhow::bail!(
                "primary native input requires a supported version and a complete matching frame"
            ),
        }
    }

    pub fn api(&self) -> &ApiIdentity {
        match self {
            Self::Http(adapter) => &adapter.api,
        }
    }

    pub fn native_version(&self) -> NativeProtocolVersion {
        match self {
            Self::Http(_) => NativeProtocolVersion::Http,
        }
    }

    pub fn kind(&self) -> ProtocolKind {
        match self {
            Self::Http(_) => ProtocolKind::Http,
        }
    }

    pub fn has_interaction(&self) -> bool {
        matches!(self, Self::Http(adapter) if adapter.interaction)
    }
}

pub fn contract(protocol: ProtocolKind) -> ProtocolContract {
    use NativeProtocolVersion as V;
    let native_versions: &'static [V] = match protocol {
        ProtocolKind::Http => &[V::Http],
        _ => &[],
    };
    ProtocolContract {
        protocol,
        role: ProtocolRole::Primary,
        native_versions,
    }
}

pub struct HttpPrimary {
    api: ApiIdentity,
    source_started_at: Option<chrono::DateTime<chrono::Utc>>,
    interaction: bool,
}

impl HttpPrimary {
    fn from_metadata(metadata: Metadata) -> Result<Self> {
        let uri: http::Uri = metadata.uri.parse()?;
        let method: http::Method = metadata.method.parse()?;
        Ok(Self {
            api: ApiIdentity::Http {
                method: method.to_string(),
                route: metadata
                    .api_pattern
                    .unwrap_or_else(|| uri.path().to_owned()),
            },
            source_started_at: metadata.timestamp,
            interaction: metadata.interaction.is_some(),
        })
    }

    pub fn source_started_at(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        self.source_started_at
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrimaryMetadata {
    pub api: ApiIdentity,
    pub clocks: crate::policy_evidence::WitnessClocks,
}

impl PrimaryMetadata {
    pub fn validate_observation(
        &self,
        request: &serde_json::Value,
        source_started_at: Option<chrono::DateTime<chrono::Utc>>,
        target_started_at: Option<chrono::DateTime<chrono::Utc>>,
    ) -> anyhow::Result<()> {
        self.validate_input(
            &PrimaryProtocol::from_metadata(Metadata::deserialize(request)?)?,
            source_started_at,
            target_started_at,
        )
    }

    pub fn validate_input(
        &self,
        input: &PrimaryProtocol,
        source_started_at: Option<chrono::DateTime<chrono::Utc>>,
        target_started_at: Option<chrono::DateTime<chrono::Utc>>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.api == *input.api(),
            "actual primary API identity differs from the recorded input"
        );
        anyhow::ensure!(
            self.clocks.case.source == source_started_at
                && self.clocks.case.target == target_started_at
                && target_started_at.is_some(),
            "actual primary clocks differ from independent request observations"
        );
        anyhow::ensure!(
            self.clocks.dependency == Default::default()
                && self.clocks.delivery == Default::default(),
            "primary metadata cannot supply dependency or delivery clocks"
        );
        Ok(())
    }
}
