//! Application assembly for independently registered dependency protocols.
use std::sync::{Arc, OnceLock};

use anyhow::Result;

pub use traffic_protocol::{
    DependencyProvider, EventHandler, FrameDecoder, Peer, Probe, ProviderRegistry, Recognition,
    Session,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DependencyProtocol(traffic_protocol::ProtocolId);

impl DependencyProtocol {
    pub const fn new(name: &'static str) -> Self {
        Self(traffic_protocol::ProtocolId::new(name))
    }
    pub const fn as_str(self) -> &'static str {
        self.0.as_str()
    }
    pub const fn id(self) -> traffic_protocol::ProtocolId {
        self.0
    }
}

impl From<DependencyProtocol> for traffic_protocol::ProtocolId {
    fn from(protocol: DependencyProtocol) -> Self {
        protocol.id()
    }
}

// Preserve the application assembly names used by existing callers.
#[allow(non_upper_case_globals)]
impl DependencyProtocol {
    pub const Http: Self = Self::new("http");
    pub const Mysql: Self = Self::new("mysql");
    pub const Redis: Self = Self::new("redis");
}

#[derive(Debug, Clone)]
pub struct DependencyProviders {
    providers: ProviderRegistry<DependencyProtocol>,
    bindings: traffic_policy_value::BindingRegistry,
}

impl Default for DependencyProviders {
    fn default() -> Self {
        Self {
            providers: ProviderRegistry::default(),
            bindings: traffic_policy_value::BindingRegistry::new(
                traffic_extensions::codecs().clone(),
            ),
        }
    }
}

impl std::ops::Deref for DependencyProviders {
    type Target = ProviderRegistry<DependencyProtocol>;
    fn deref(&self) -> &Self::Target {
        &self.providers
    }
}
impl DependencyProviders {
    /// A provider is the single authority for its connection identity.
    pub fn register(
        &mut self,
        provider: Arc<dyn DependencyProvider>,
    ) -> Result<DependencyProtocol> {
        let protocol = DependencyProtocol::new(provider.name());
        self.providers.register(protocol, provider)?;
        Ok(protocol)
    }

    pub fn replace(&mut self, provider: Arc<dyn DependencyProvider>) -> Result<()> {
        self.providers
            .replace(DependencyProtocol::new(provider.name()), provider)
    }

    pub fn register_evidence(
        &mut self,
        name: &str,
        adapter: Arc<dyn traffic_protocol::evidence::EvidenceAdapter>,
    ) -> Result<()> {
        self.providers.register_evidence(name, adapter)
    }

    pub fn connection_provider(
        &self,
        protocol: traffic_protocol::ProtocolId,
    ) -> Result<&traffic_protocol::RegisteredProtocol<DependencyProtocol>> {
        self.by_name(protocol.as_str()).ok_or_else(|| {
            anyhow::anyhow!("native connection provider {protocol} is not registered")
        })
    }
    pub fn generated_fields(
        &self,
        protocol: &str,
    ) -> Result<Box<dyn traffic_protocol::generated::RequestFields>> {
        let entry = self.by_name(protocol).ok_or_else(|| {
            anyhow::anyhow!("generated reference requires an installed dependency provider")
        })?;
        entry.provider.generated_fields().ok_or_else(|| {
            anyhow::anyhow!(
                "{} does not support generated request references",
                entry.provider.name()
            )
        })
    }
    pub fn bindings(&self) -> &traffic_policy_value::BindingRegistry {
        &self.bindings
    }
    pub fn bindings_mut(&mut self) -> &mut traffic_policy_value::BindingRegistry {
        &mut self.bindings
    }
}

pub mod evidence;
pub mod recording;
pub mod replay {
    pub mod report {
        pub mod codecs;
        #[cfg(test)]
        pub use traffic_engine_replay::protocols::replay::report::ownership;
    }
    #[cfg(test)]
    pub use traffic_engine_replay::protocols::replay::{mysql_source_witness, source};
}

pub fn default_providers() -> Arc<DependencyProviders> {
    static PROVIDERS: OnceLock<Arc<DependencyProviders>> = OnceLock::new();
    Arc::clone(PROVIDERS.get_or_init(|| {
        let mut providers = DependencyProviders::default();
        for entry in traffic_extensions::protocols().registrations() {
            providers
                .register(entry.provider.clone())
                .expect("extension catalog has unique protocol identities");
        }
        providers
            .register_evidence("transport", Arc::new(evidence::TransportEvidence))
            .expect("unique transport evidence adapter");
        providers
            .providers
            .register_evidence_index_fallback(
                "historical",
                Arc::new(evidence::historical::Historical),
            )
            .expect("unique historical index adapter");
        for protocol in replay::report::codecs::HISTORICAL_PROTOCOLS {
            providers
                .providers
                .register_historical_report(
                    traffic_protocol::ProtocolId::new(protocol),
                    Arc::new(replay::report::codecs::Builtin),
                )
                .expect("unique built-in report codec");
        }
        Arc::new(providers)
    }))
}

pub fn http_session(providers: &DependencyProviders) -> Result<traffic_protocol_http::HttpSession> {
    providers.create_session(DependencyProtocol::Http)?.bind()
}

#[allow(dead_code)]
pub fn mysql_session(
    providers: &DependencyProviders,
) -> Result<traffic_protocol_mysql::MysqlSession> {
    providers.create_session(DependencyProtocol::Mysql)?.bind()
}

#[allow(dead_code)]
pub fn redis_session(
    providers: &DependencyProviders,
) -> Result<traffic_protocol_redis::RedisSession> {
    providers.create_session(DependencyProtocol::Redis)?.bind()
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
