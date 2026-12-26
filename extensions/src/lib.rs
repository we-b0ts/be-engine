//! Codec and policy installations shared by the policy compiler and application.
use anyhow::Result;
use std::sync;
use traffic_policy::PolicyRegistry;
use traffic_value::codec::CodecRegistry;

#[cfg(test)]
mod tests;

pub fn codecs() -> &'static CodecRegistry {
    static REGISTRY: sync::OnceLock<CodecRegistry> = sync::OnceLock::new();
    REGISTRY.get_or_init(|| build_codecs().expect("extension catalog has unique codec identities"))
}

pub fn policies() -> &'static PolicyRegistry {
    static REGISTRY: sync::OnceLock<PolicyRegistry> = sync::OnceLock::new();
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

#[allow(unused_mut)] // Each installation is independently feature-selected.
pub fn build_codecs() -> Result<CodecRegistry> {
    let mut registry = CodecRegistry::default();
    #[cfg(feature = "codec-json")]
    registry.register(sync::Arc::new(traffic_codec_json::JsonCodec))?;
    #[cfg(feature = "codec-json")]
    registry.register(sync::Arc::new(traffic_codec_json::JsonScalarCodec))?;
    #[cfg(feature = "codec-protobuf")]
    registry.register(sync::Arc::new(traffic_codec_protobuf::ProtobufProvider))?;
    #[cfg(feature = "codec-string")]
    registry.register(sync::Arc::new(traffic_codec_string::StringCodec))?;
    #[cfg(feature = "codec-bytes")]
    registry.register(sync::Arc::new(traffic_codec_bytes::BytesCodec))?;
    Ok(registry)
}

#[allow(unused_mut)] // An installation with no policies is a supported catalog.
pub fn build_policies() -> Result<PolicyRegistry> {
    let mut registry = PolicyRegistry::default();
    #[cfg(feature = "policy-time")]
    registry.register(sync::Arc::new(traffic_policy_time::DurationPolicy))?;
    #[cfg(feature = "policy-time")]
    registry.register(sync::Arc::new(traffic_policy_time::TimestampPolicy))?;
    #[cfg(feature = "policy-time")]
    registry.register(sync::Arc::new(traffic_policy_time::DynamicTimestampPolicy))?;
    #[cfg(feature = "policy-identity")]
    registry.register(sync::Arc::new(traffic_policy_identity::IdentityPolicy))?;
    #[cfg(feature = "policy-response-rewrite")]
    registry.register(sync::Arc::new(
        traffic_response_rewrite::ResponseRewritePolicy,
    ))?;
    Ok(registry)
}
