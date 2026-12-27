//! Application assembly for independently registered dependency protocols.
use std::sync::{Arc, OnceLock};

use anyhow::Result;

pub use traffic_protocol::{
    DependencyProvider, EventHandler, FrameDecoder, Peer, Probe, ProviderRegistry, Recognition,
    Session,
};

pub use traffic_protocol::ProtocolId as DependencyProtocol;
pub use traffic_protocol_http::ID as HTTP;
pub use traffic_protocol_mysql::ID as MYSQL;
pub use traffic_protocol_redis::ID as REDIS;

#[derive(Debug, Clone)]
pub struct DependencyProviders {
    providers: ProviderRegistry,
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
    type Target = ProviderRegistry;
    fn deref(&self) -> &Self::Target {
        &self.providers
    }
}
impl std::ops::DerefMut for DependencyProviders {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.providers
    }
}
impl DependencyProviders {
    pub fn connection_provider(
        &self,
        protocol: traffic_protocol::ProtocolId,
    ) -> Result<&traffic_protocol::RegisteredProtocol> {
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
        let mut providers = DependencyProviders {
            providers: traffic_protocol_catalog::protocols().clone(),
            ..Default::default()
        };
        providers
            .register_evidence("transport", Arc::new(evidence::TransportEvidence))
            .expect("unique transport evidence adapter");
        providers
            .register_evidence_index_fallback(
                "historical",
                Arc::new(evidence::historical::Historical),
            )
            .expect("unique historical index adapter");
        for protocol in replay::report::codecs::HISTORICAL_PROTOCOLS {
            providers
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
    providers.create_session(HTTP)?.bind()
}

#[allow(dead_code)]
pub fn mysql_session(
    providers: &DependencyProviders,
) -> Result<traffic_protocol_mysql::MysqlSession> {
    providers.create_session(MYSQL)?.bind()
}

#[allow(dead_code)]
pub fn redis_session(
    providers: &DependencyProviders,
) -> Result<traffic_protocol_redis::RedisSession> {
    providers.create_session(REDIS)?.bind()
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
