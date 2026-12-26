//! Application extension catalog. Framework crates depend on the contracts.
use anyhow::Result;
use std::sync::Arc;
use std::sync::OnceLock;
use traffic_policy::PolicyRegistry;
use traffic_protocol::{DependencyProvider, ProtocolId, ProviderRegistry};
use traffic_value::codec::CodecRegistry;

#[cfg(test)]
mod tests;

/// Default installation shared by authoring and application assembly.
/// Runtime instances may independently replace or extend these providers.
pub fn protocols() -> &'static ProviderRegistry<ProtocolId> {
    static REGISTRY: OnceLock<ProviderRegistry<ProtocolId>> = OnceLock::new();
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
                .register(ProtocolId::new(provider.name()), provider.clone())
                .expect("extension catalog has unique protocol identities");
        }
        registry
    })
}

pub fn codecs() -> &'static CodecRegistry {
    static REGISTRY: OnceLock<CodecRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| build_codecs().expect("extension catalog has unique codec identities"))
}

pub fn policies() -> &'static PolicyRegistry {
    static REGISTRY: OnceLock<PolicyRegistry> = OnceLock::new();
    REGISTRY
        .get_or_init(|| build_policies().expect("extension catalog has unique policy identities"))
}

/// Stable implementation identities used by prepared-value and runtime evidence caches.
pub fn semantics() -> serde_json::Value {
    serde_json::json!({
        "codecs": codecs().descriptors()
            .map(|descriptor| (descriptor.id, descriptor.version))
            .collect::<Vec<_>>(),
        "policies": policies().descriptors()
            .map(|descriptor| (descriptor.id, descriptor.version, descriptor.actions))
            .collect::<Vec<_>>(),
    })
}

#[allow(unused_mut, unused_imports)] // Each installation is independently feature-selected.
pub fn build_codecs() -> Result<CodecRegistry> {
    let mut registry = CodecRegistry::default();
    #[cfg(feature = "codec-json")]
    registry.register(Arc::new(traffic_codec_json::JsonCodec))?;
    #[cfg(feature = "codec-json")]
    registry.register(Arc::new(traffic_codec_json::JsonScalarCodec))?;
    #[cfg(feature = "codec-protobuf")]
    registry.register(Arc::new(traffic_codec_protobuf::ProtobufProvider))?;
    #[cfg(feature = "codec-string")]
    registry.register(Arc::new(traffic_codec_string::StringCodec))?;
    #[cfg(feature = "codec-bytes")]
    registry.register(Arc::new(traffic_codec_bytes::BytesCodec))?;
    Ok(registry)
}

#[allow(unused_mut)] // An installation with no policies is a supported catalog.
pub fn build_policies() -> Result<PolicyRegistry> {
    let mut registry = PolicyRegistry::default();
    #[cfg(feature = "policy-time")]
    registry.register(Arc::new(traffic_policy_time::DurationPolicy))?;
    #[cfg(feature = "policy-time")]
    registry.register(Arc::new(traffic_policy_time::TimestampPolicy))?;
    #[cfg(feature = "policy-time")]
    registry.register(Arc::new(traffic_policy_time::DynamicTimestampPolicy))?;
    #[cfg(feature = "policy-identity")]
    registry.register(Arc::new(traffic_policy_identity::IdentityPolicy))?;
    #[cfg(feature = "policy-response-rewrite")]
    registry.register(Arc::new(traffic_response_rewrite::ResponseRewritePolicy))?;
    Ok(registry)
}
