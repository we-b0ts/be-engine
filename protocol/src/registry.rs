//! Atomic installation of connection identities, evidence and reports.
use super::*;
use std::collections::BTreeMap;

/// Immutable after startup assembly. Sessions keep using the provider selected
/// for their connection, independently of other recorder or Replay instances.
#[derive(Clone, Default)]
pub struct ProviderRegistry {
    providers: Vec<RegisteredProtocol>,
    names: BTreeMap<&'static str, usize>,
    evidence: evidence::EvidenceRegistry,
    reports: report::CodecRegistry,
}

impl std::fmt::Debug for ProviderRegistry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_list()
            .entries(self.providers.iter().map(|entry| entry.kind))
            .finish()
    }
}

impl ProviderRegistry {
    pub fn register(&mut self, provider: Arc<dyn DependencyProvider>) -> Result<ProtocolId> {
        let kind = ProtocolId::new(provider.name());
        self.install(kind, provider, None)?;
        Ok(kind)
    }

    pub fn recognize(&self, probe: Probe<'_>) -> Result<Detection> {
        recognize(&self.providers, probe)
    }

    /// Replacement is selected by canonical identity. An alias can never
    /// dislodge its owner or silently turn into a new provider.
    pub fn replace(&mut self, provider: Arc<dyn DependencyProvider>) -> Result<()> {
        let name = provider.name();
        let index = self
            .names
            .get(name)
            .copied()
            .filter(|&i| self.providers[i].kind.as_str() == name)
            .ok_or_else(|| anyhow::anyhow!("dependency provider {name:?} is not registered"))?;
        self.install(ProtocolId::new(name), provider, Some(index))
    }

    fn install(
        &mut self,
        kind: ProtocolId,
        provider: Arc<dyn DependencyProvider>,
        replaced: Option<usize>,
    ) -> Result<()> {
        let index = replaced.unwrap_or(self.providers.len());
        let old = replaced.map(|i| self.providers[i].kind.as_str());
        let mut names = self.names.clone();
        if old.is_some() {
            names.retain(|_, owner| *owner != index);
        }
        let name = kind.as_str();
        let aliases = provider.aliases();
        for key in std::iter::once(name).chain(aliases.iter().copied()) {
            ensure!(
                !key.is_empty() && !key.chars().any(|c| c.is_control() || c.is_whitespace()),
                "invalid dependency provider name or alias {key:?}"
            );
            ensure!(
                !matches!(key, "raw" | "auto"),
                "dependency provider name {key:?} is reserved for transport selection"
            );
            ensure!(
                names.insert(key, index).is_none(),
                "duplicate dependency provider name or alias {key:?}"
            );
            ensure!(
                old == Some(key) || !self.evidence.has_owner(key),
                "dependency provider name {key:?} belongs to another evidence owner"
            );
        }

        // Work on detached registries so a collision in the final report
        // alias cannot change recognition or the event decoder.
        let mut evidence = self.evidence.clone();
        let mut reports = self.reports.clone();
        if let Some(old) = old {
            evidence.replace(old, name, provider.evidence())?;
            reports.release(ProtocolId::new(old));
        } else if let Some(adapter) = provider.evidence() {
            evidence.register(name, adapter)?;
        }
        reports.claim(kind, aliases, provider.report_codec())?;
        self.names = names;
        self.evidence = evidence;
        self.reports = reports;
        let entry = RegisteredProtocol { kind, provider };
        if let Some(index) = replaced {
            self.providers[index] = entry;
        } else {
            self.providers.push(entry);
        }
        Ok(())
    }

    /// Only names owned by providers in this instance can become runtime
    /// identities. Preserve a transport alias such as HTTPS when requested.
    pub fn protocol_id(&self, name: &str) -> Option<ProtocolId> {
        self.names
            .get_key_value(name)
            .map(|(&name, _)| ProtocolId::new(name))
    }

    pub fn by_name(&self, name: &str) -> Option<&RegisteredProtocol> {
        self.names.get(name).map(|&index| &self.providers[index])
    }

    pub fn provider(&self, kind: ProtocolId) -> Result<&Arc<dyn DependencyProvider>> {
        self.by_name(kind.as_str())
            .map(|registered| &registered.provider)
            .ok_or_else(|| anyhow::anyhow!("dependency provider {kind} is not registered"))
    }

    pub fn create_session(&self, kind: ProtocolId) -> Result<Session> {
        self.provider(kind)?.create_session()
    }

    pub fn evidence(&self) -> &evidence::EvidenceRegistry {
        &self.evidence
    }

    pub fn report_codecs(&self) -> &report::CodecRegistry {
        &self.reports
    }

    pub fn register_report_codec(
        &mut self,
        protocol: ProtocolId,
        codec: Arc<dyn report::ReportCodec>,
    ) -> Result<()> {
        self.reports.register(protocol, codec)
    }

    pub fn register_historical_report(
        &mut self,
        protocol: ProtocolId,
        codec: Arc<dyn report::ReportCodec>,
    ) -> Result<()> {
        self.reports.historical(protocol, codec)
    }

    pub fn report_codec(&self, protocol: &str) -> Option<Arc<dyn report::ReportCodec>> {
        self.reports.codec(protocol)
    }

    pub fn registrations(&self) -> &[RegisteredProtocol] {
        &self.providers
    }

    pub fn event_provider(&self, event: &serde_json::Value) -> Option<&RegisteredProtocol> {
        self.provider_for_event_type(event["event_type"].as_str()?)
    }

    pub fn provider_for_event_type(&self, event_type: &str) -> Option<&RegisteredProtocol> {
        let owner = self.evidence.owner_for_event_type(event_type)?;
        self.by_name(owner)
    }

    pub fn register_evidence(
        &mut self,
        name: &str,
        adapter: Arc<dyn evidence::EvidenceAdapter>,
    ) -> Result<()> {
        ensure!(
            self.by_name(name).is_none(),
            "evidence adapter name belongs to a registered connection provider"
        );
        self.evidence.register(name, adapter)
    }

    pub fn register_evidence_index_fallback(
        &mut self,
        name: &str,
        adapter: std::sync::Arc<dyn evidence::EvidenceAdapter>,
    ) -> anyhow::Result<()> {
        ensure!(
            self.by_name(name).is_none(),
            "evidence fallback belongs to a registered connection provider"
        );
        self.evidence.register_index_fallback(name, adapter)
    }
}
