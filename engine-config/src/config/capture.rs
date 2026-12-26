//! Business capture requirements compiled into Recorder transport facilities.

use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value};

use super::ProtocolName;
use traffic_protocol::ProviderRegistry;

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CaptureConfig {
    pub ingress: Vec<ProtocolName>,
    pub dependencies: Vec<ProtocolName>,
}

impl CaptureConfig {
    /// Resolve declarations against the installation that will record them.
    /// Persist canonical names so serialization never needs a global catalog.
    pub fn resolve<K: Copy + PartialEq>(&mut self, providers: &ProviderRegistry<K>) -> Result<()> {
        for (role, protocols) in [
            ("ingress", &mut self.ingress),
            ("dependencies", &mut self.dependencies),
        ] {
            let mut seen = BTreeSet::new();
            for protocol in protocols {
                let name = protocol.as_str();
                ensure!(
                    role != "ingress" || name == "http",
                    "recorder.capture.ingress does not support {name}"
                );
                let entry = providers.by_name(name).with_context(|| format!(
                    "recorder.capture.{role} requires an installed {name} protocol implementation"
                ))?;
                let canonical = entry.provider.name();
                ensure!(
                    canonical == "http" || entry.provider.native_protocol().is_some(),
                    "recorder.capture.{role} requires {name} to support native recording"
                );
                ensure!(
                    seen.insert(canonical),
                    "duplicate {canonical} in recorder.capture.{role} (declared as {name})"
                );
                if name != canonical {
                    *protocol = canonical.into();
                }
            }
        }
        Ok(())
    }
}

/// Select required facilities, without discarding undeclared observed traffic.
/// This runs only at the authoring boundary; runtime overrides stay authoritative.
pub(super) fn compile(document: &mut Mapping, capture: &CaptureConfig) -> Result<()> {
    for protocol in &capture.ingress {
        require(document, "http_gateway", "enabled", "ingress", protocol)?;
    }
    for protocol in &capture.dependencies {
        for section in ["dns_mock", "tcp_gateway", "tcp_gateway.protocol_detection"] {
            require(document, section, "enabled", "dependencies", protocol)?;
        }
        if protocol.as_str() == "http" {
            for field in ["record_http", "mitm_https"] {
                require(document, "tcp_gateway", field, "dependencies", protocol)?;
            }
        }
    }

    if !document.contains_key("artifacts") {
        document.insert(
            "artifacts".into(),
            serde_yaml::to_value(super::ArtifactsConfig {
                root_dir: PathBuf::from(crate::repository::LOCAL_ARTIFACTS_ROOT),
            })?,
        );
    }
    if !capture.dependencies.is_empty() {
        let artifacts_root = document
            .get("artifacts")
            .and_then(|value| value.get("root_dir"))
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(crate::repository::LOCAL_ARTIFACTS_ROOT));
        let dns = section(document, "dns_mock")?;
        dns.entry("registry_path".into())
            .or_insert(serde_yaml::to_value(
                artifacts_root.join("fake_dns_registry.json"),
            )?);
    }
    Ok(())
}

fn section<'a>(document: &'a mut Mapping, name: &str) -> Result<&'a mut Mapping> {
    let mut section = document;
    for component in name.split('.') {
        section = section
            .entry(component.into())
            .or_insert_with(|| Value::Mapping(Mapping::new()))
            .as_mapping_mut()
            .with_context(|| format!("recorder.{name} must be a mapping"))?;
    }
    Ok(section)
}

fn require(
    document: &mut Mapping,
    name: &str,
    field: &str,
    role: &str,
    protocol: &ProtocolName,
) -> Result<()> {
    let settings = section(document, name)?;
    if let Some(explicit) = settings.get(field) {
        ensure!(
            explicit.as_bool() == Some(true),
            "recorder.capture.{role} requires {}: recorder.{name}.{field} must be true; remove the conflicting override",
            protocol.as_str()
        );
    } else {
        settings.insert(field.into(), Value::Bool(true));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
