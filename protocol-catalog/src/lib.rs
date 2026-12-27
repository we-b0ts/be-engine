//! Default protocol installation. Codec and policy selection is independent.
use std::sync::{Arc, OnceLock};
use traffic_protocol::{DependencyProvider, ProviderRegistry};

#[cfg(test)]
mod tests;

/// Default installation shared by authoring and application assembly.
/// Runtime instances may independently replace or extend these providers.
pub fn protocols() -> &'static ProviderRegistry {
    static REGISTRY: OnceLock<ProviderRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let providers: &[Arc<dyn DependencyProvider>] = &[
            #[cfg(feature = "protocol-http")]
            Arc::new(traffic_protocol_http::HttpProvider),
            #[cfg(feature = "protocol-mysql")]
            Arc::new(traffic_protocol_mysql::MysqlProvider),
            #[cfg(feature = "protocol-redis")]
            Arc::new(traffic_protocol_redis::RedisProvider),
            #[cfg(feature = "protocol-fixture")]
            Arc::new(traffic_protocol_fixture::Provider),
        ];
        let mut registry = ProviderRegistry::default();
        for provider in providers {
            registry
                .register(provider.clone())
                .expect("extension catalog has unique protocol identities");
        }
        registry
    })
}
