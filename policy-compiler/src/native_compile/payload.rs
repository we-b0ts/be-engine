//! Resolve the response carrier and bind it to this compilation's installation.
use std::sync::Arc;

use anyhow::Result;
use traffic_contract::codec::{Codec, CodecPlan};
use traffic_policy_schema::native::{NativeEffect, NativeRule, ResponseIdentityEffect};

#[derive(Debug, Clone)]
pub struct CompiledBodyCodec {
    pub declaration: Codec,
    pub plan: Arc<CodecPlan>,
}

impl PartialEq for CompiledBodyCodec {
    fn eq(&self, other: &Self) -> bool {
        self.declaration == other.declaration
    }
}

pub(super) fn compile(
    rule: &NativeRule,
    context: &crate::CompilationContext<'_>,
) -> Result<Option<CompiledBodyCodec>> {
    let declaration = match &rule.effect {
        NativeEffect::ResponseBody(effect) => effect.value_codec()?,
        NativeEffect::ResponseGenerated(_)
        | NativeEffect::ResponseIdentity(ResponseIdentityEffect::Json { .. }) => Some(Codec::Json),
        NativeEffect::ResponseJwt(effect) if effect.location.is_none() => Some(Codec::Json),
        _ => None,
    };
    declaration
        .map(|declaration| {
            Ok(CompiledBodyCodec {
                plan: Arc::new(CodecPlan::compile(&declaration, context.codecs)?),
                declaration,
            })
        })
        .transpose()
}
