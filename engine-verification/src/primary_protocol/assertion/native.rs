//! Native JSON assertions share traversal, strict remainder and staged bindings.
pub(super) mod body;
mod header_jwt;
pub(super) mod response_identity;
#[cfg(test)]
mod tests;
pub use body::{compare_body, compare_header};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde_json::Value;

use crate::policy::native::ResponseIdentityEffect;
use crate::policy::native::{BodyCodec, GeneratedResponse, NativeEffect};
use crate::policy::runtime::native_crypto_key::EncryptionKeySnapshot;
use crate::policy::{CompiledNativeRule, CompiledPolicy, CompiledRule};
use crate::value_contract::json::{
    self, AnchorClocks, Comparison, Field, LeafContext, LeafObservations, NativeField,
    NonceIdentity, VerifiedField,
};
use response_identity::ResponseIdentities;

struct GeneratedField {
    id: String,
    pointer: String,
    contract: GeneratedResponse,
    key: Option<EncryptionKeySnapshot>,
}

struct JwtField {
    id: String,
    rule: crate::policy::runtime::ResponseJwtRule,
    key: super::jwt::keys::VerificationKey,
}

/// Keys are resolved once from frozen startup inputs or immutable Source data.
/// This deliberately has no Debug/Serialize: key bytes cannot enter reports.
pub struct NativeResponseContext {
    generated: Vec<GeneratedField>,
    jwt: Vec<JwtField>,
    header_jwt: Vec<JwtField>,
    identities: ResponseIdentities,
    codec: Option<crate::policy::Codec>,
    codec_ids: Vec<String>,
}

pub fn needs_startup(rules: &[&CompiledNativeRule]) -> bool {
    rules.iter().any(|rule| match &rule.rule.effect {
        NativeEffect::ResponseJwt(effect) => matches!(
            effect.signing_key,
            crate::policy::native::ResponseSigningKey::Startup { .. }
        ),
        NativeEffect::ResponseGenerated(effect) => effect
            .fields
            .values()
            .any(|value| matches!(value.contract, GeneratedResponse::EncryptedJson { .. })),
        _ => false,
    })
}

pub fn selected<'a>(
    compiled: &'a CompiledPolicy,
    method: &str,
    path: &str,
    source_body: Option<&Value>,
) -> Vec<&'a CompiledNativeRule> {
    compiled
        .native
        .iter()
        .filter(|compiled| {
            let guard = crate::policy::runtime::native_projection::NativeScopeGuard::from_rule(
                &compiled.rule,
            );
            guard.matches_case(method, path, source_body)
        })
        .collect()
}

impl NativeResponseContext {
    pub(super) fn body_patterns(&self) -> impl Iterator<Item = &str> {
        self.generated
            .iter()
            .map(|field| field.pointer.as_str())
            .chain(self.jwt.iter().flat_map(|field| {
                std::iter::once(field.rule.pointer.as_str())
                    .chain(field.rule.companion_pointers())
                    .chain(field.rule.ttl.iter().map(String::as_str))
            }))
            .chain(self.identities.body_paths())
    }

    #[cfg(test)]
    pub fn load(
        compiled: &CompiledPolicy,
        method: &str,
        path: &str,
        source_body: Option<&Value>,
        target_root: &Path,
        case_dir: &Path,
    ) -> Result<Self> {
        Self::from_rules(
            &selected(compiled, method, path, source_body),
            target_root,
            case_dir,
        )
    }

    pub fn from_rules(
        rules: &[&CompiledNativeRule],
        target_root: &Path,
        case_dir: &Path,
    ) -> Result<Self> {
        let root = target_root;
        let mut output = Self {
            generated: vec![],
            jwt: vec![],
            header_jwt: vec![],
            identities: ResponseIdentities::default(),
            codec: None,
            codec_ids: vec![],
        };
        for compiled in rules {
            let rule = &compiled.rule;
            match &rule.effect {
                NativeEffect::ResponseGenerated(effect) => {
                    output.add_codec(crate::policy::Codec::Json)?;
                    for (pointer, value) in &effect.fields {
                        let key =
                            if let GeneratedResponse::EncryptedJson { key, .. } = &value.contract {
                                Some(EncryptionKeySnapshot::resolve(root, key)?)
                            } else {
                                None
                            };
                        output.generated.push(GeneratedField {
                            id: rule.id.clone(),
                            pointer: pointer.clone(),
                            contract: value.contract.clone(),
                            key,
                        });
                    }
                }
                NativeEffect::ResponseJwt(effect) => {
                    if effect.location.is_none() {
                        output.add_codec(crate::policy::Codec::Json)?;
                    }
                    let jwt = crate::policy::runtime::native_projection::project_jwt(
                        effect,
                        rule.proof.as_ref(),
                    )?;
                    let resource = match &effect.signing_key {
                        crate::policy::native::ResponseSigningKey::RecordedPublicKey {
                            resource,
                            ..
                        } => Some(resource.as_ref()),
                        _ => None,
                    };
                    let key = super::jwt::keys::VerificationKey::resolve_scoped(
                        root,
                        &jwt.signing_key_source,
                        case_dir,
                        resource,
                    )?;
                    let fields = if effect.location.is_some() {
                        &mut output.header_jwt
                    } else {
                        &mut output.jwt
                    };
                    fields.push(JwtField {
                        id: rule.id.clone(),
                        rule: jwt,
                        key,
                    });
                }
                NativeEffect::ResponseIdentity(effect) => {
                    if matches!(effect, ResponseIdentityEffect::Json { .. }) {
                        output.add_codec(crate::policy::Codec::Json)?;
                    }
                    output.identities.insert(&rule.id, effect);
                }
                NativeEffect::ResponseBody(effect) if effect.codec == BodyCodec::Json => {
                    output.add_codec(crate::policy::Codec::Json)?;
                }
                NativeEffect::ResponseBody(effect) if effect.codec == BodyCodec::Protobuf => {
                    output.add_codec(
                        effect
                            .value_codec(traffic_extensions::codecs())?
                            .context("native Protobuf codec is absent")?,
                    )?;
                }
                _ => (),
            }
        }
        Ok(output)
    }

    fn add_codec(&mut self, codec: crate::policy::Codec) -> Result<()> {
        if let Some(current) = &mut self.codec {
            crate::value_contract::encoded::merge_codec(current, &codec)?;
        } else {
            self.codec = Some(codec);
        }
        Ok(())
    }

    pub fn payload_codec(&self, rules: &[&CompiledRule]) -> Result<crate::policy::Codec> {
        let mut codec = if rules.is_empty() {
            self.codec
                .clone()
                .context("response has no value contracts")?
        } else {
            crate::value_contract::encoded::merged_codec(rules)?
        };
        if let Some(native) = &self.codec {
            crate::value_contract::encoded::merge_codec(&mut codec, native)?;
        }
        Ok(codec)
    }

    pub fn compare_encoded(
        &self,
        source: &[u8],
        target: &[u8],
        rules: &[&CompiledRule],
        clocks: AnchorClocks,
    ) -> Result<Comparison> {
        self.compare_encoded_global(source, target, rules, None, clocks)
    }

    pub fn compare_encoded_global(
        &self,
        source: &[u8],
        target: &[u8],
        rules: &[&CompiledRule],
        global: Option<&crate::policy::CompiledJsonPolicy>,
        clocks: AnchorClocks,
    ) -> Result<Comparison> {
        let codec = self.payload_codec(rules)?;
        let (source, target) = if crate::value_codec::protobuf_schema(&codec).is_some() {
            super::protobuf::payload_pair(source, target)?
        } else {
            (source, target)
        };
        let source = crate::value_codec::CodecView::decode(&codec, source)?;
        let target = crate::value_codec::CodecView::decode(&codec, target)?;
        let mut paths = self.body_patterns().map(str::to_owned).collect::<Vec<_>>();
        if let Some(global) = global {
            paths.extend(
                global
                    .fields_with_clocks(&source.logical, clocks)?
                    .into_iter()
                    .map(|(pointer, _)| pointer),
            );
        }
        let protocol_checks = global
            .map(|plan| crate::value_contract::global_protocol::checks(plan, &source.logical))
            .transpose()?;
        if let Some(checks) = &protocol_checks {
            paths.extend(
                checks
                    .fields()
                    .into_iter()
                    .map(|field| field.pointer.to_owned()),
            );
        }
        if source.retains_unselected_encoding()
            && let Some(matcher) = global.and_then(crate::policy::CompiledJsonPolicy::auth_matcher)
        {
            paths.extend(matcher.matching_string_paths(source.value(), target.value(), clocks));
        }
        let source_paths =
            crate::value_contract::encoded::comparison_paths(&source.logical, rules)?
                .into_iter()
                .chain(paths.iter().cloned())
                .collect::<Vec<_>>();
        let target_paths =
            crate::value_contract::encoded::comparison_paths(&target.logical, rules)?
                .into_iter()
                .chain(paths.iter().cloned())
                .collect::<Vec<_>>();
        let positional =
            global.is_some_and(crate::policy::CompiledJsonPolicy::infers_positional_identities);
        let mut compared = self.compare_values_global(
            &serde_json::to_value(source.logical_positional_view(&source_paths, positional))?,
            &serde_json::to_value(target.logical_positional_view(&target_paths, positional))?,
            rules,
            global,
            clocks,
        )?;
        compared.scope_codec_positions(&source);
        Ok(compared)
    }

    pub fn compare_encoded_source_coverage(
        &self,
        source: &[u8],
        rules: &[&CompiledRule],
        global: Option<&crate::policy::CompiledJsonPolicy>,
        clocks: AnchorClocks,
    ) -> Result<Comparison> {
        self.compare_encoded_global(source, source, rules, global, clocks)
    }

    pub fn is_empty(&self) -> bool {
        self.generated.is_empty() && self.jwt.is_empty() && self.codec.is_none()
    }

    pub(super) fn compare_identity_headers(
        &self,
        source: Option<&crate::protocols::recording::events::HeaderMapSnapshot>,
        target: Option<&crate::protocols::recording::events::HeaderMapSnapshot>,
        default_location: Option<(&crate::policy::CompiledJsonPolicy, AnchorClocks)>,
        report: &mut super::ResponseAssertionCaseReport,
    ) -> Result<()> {
        self.identities
            .compare_headers(source, target, default_location, report)
    }

    pub fn rule_ids(&self) -> Vec<String> {
        self.generated
            .iter()
            .map(|field| field.id.clone())
            .chain(self.jwt.iter().map(|field| field.id.clone()))
            .chain(self.identities.body_rule_ids().map(str::to_owned))
            .chain(self.codec_ids.iter().cloned())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn key_witnesses(&self) -> impl Iterator<Item = &(PathBuf, String)> {
        self.jwt
            .iter()
            .chain(&self.header_jwt)
            .flat_map(|field| field.key.witnesses())
            .chain(
                self.generated
                    .iter()
                    .filter_map(|field| field.key.as_ref())
                    .flat_map(EncryptionKeySnapshot::witnesses),
            )
    }

    pub fn ensure_current(&self) -> Result<()> {
        for field in &self.generated {
            if let Some(key) = &field.key {
                key.ensure_current()?;
            }
        }
        for field in self.jwt.iter().chain(&self.header_jwt) {
            field.key.ensure_current()?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn compare_json(
        &self,
        source: &Value,
        target: &Value,
        rules: &[&CompiledRule],
        clocks: AnchorClocks,
    ) -> Result<Comparison> {
        anyhow::ensure!(
            self.payload_codec(rules)? == crate::policy::Codec::Json,
            "JSON comparison requires a JSON codec"
        );
        self.compare_values(source, target, rules, clocks)
    }

    #[cfg(test)]
    fn compare_values(
        &self,
        source: &Value,
        target: &Value,
        rules: &[&CompiledRule],
        clocks: AnchorClocks,
    ) -> Result<Comparison> {
        self.compare_values_global(source, target, rules, None, clocks)
    }

    fn compare_values_global(
        &self,
        source: &Value,
        target: &Value,
        rules: &[&CompiledRule],
        global: Option<&crate::policy::CompiledJsonPolicy>,
        clocks: AnchorClocks,
    ) -> Result<Comparison> {
        self.ensure_current()?;
        let global_fields = global
            .map(|plan| plan.selected_fields_with_clocks(source, clocks))
            .transpose()?
            .unwrap_or_default();
        let mut fields = rules
            .iter()
            .flat_map(|rule| {
                rule.rule
                    .contract
                    .iter()
                    .map(move |(pointer, contract)| Field {
                        rule_id: &rule.rule.id,
                        pointer,
                        contract,
                    })
            })
            .collect::<Vec<_>>();
        let native_owned = fields
            .iter()
            .map(|field| field.pointer)
            .chain(self.body_patterns())
            .map(|pattern| crate::value_contract::delivery::select(pattern, source))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect::<BTreeSet<_>>();
        let identity_owned = self
            .identities
            .body_paths()
            .map(|pattern| crate::value_contract::delivery::select(pattern, source))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect::<BTreeSet<_>>();
        for selected in &global_fields {
            let pointer = &selected.pointer;
            let contract = &selected.contract;
            if identity_owned.contains(pointer)
                || (selected.origin == traffic_policy_value::fields::FieldOrigin::Inferred
                    && native_owned.contains(pointer))
            {
                continue;
            }
            if !fields
                .iter()
                .any(|field| field.pointer == pointer && field.contract == contract)
            {
                fields.push(Field {
                    rule_id: selected.rule_id,
                    pointer,
                    contract,
                });
            }
        }
        let generated = self
            .generated
            .iter()
            .map(|field| NativeField {
                rule_id: &field.id,
                pointer: &field.pointer,
                contract: &field.contract,
                key: field.key.as_ref().map(EncryptionKeySnapshot::bytes),
                global: global.map(|plan| plan as &dyn traffic_policy_value::formats::FormatHost),
            })
            .collect::<Vec<_>>();
        type Verifier<'a> =
            Box<dyn Fn(LeafContext<'_>) -> std::result::Result<LeafObservations, String> + 'a>;
        let mut callbacks = Vec::<(&str, &str, Verifier<'_>)>::new();
        for field in &self.jwt {
            let rule = &field.rule;
            for pointer in std::iter::once(rule.pointer.as_str())
                .chain(rule.companion_pointers())
                .chain(rule.ttl.iter().map(String::as_str))
            {
                let token = pointer == rule.pointer;
                callbacks.push((
                    &field.id,
                    pointer,
                    Box::new(move |context| {
                        let source_pointer =
                            crate::policy::runtime::ResponseJwtRule::concrete_pointer(
                                &rule.pointer,
                                context.source_pointer,
                            );
                        let target_pointer =
                            crate::policy::runtime::ResponseJwtRule::concrete_pointer(
                                &rule.pointer,
                                context.target_pointer,
                            );
                        let source = context
                            .source_root
                            .pointer(&source_pointer)
                            .ok_or_else(|| "signed Source token is absent".to_string())?;
                        let target = context
                            .target_root
                            .pointer(&target_pointer)
                            .ok_or_else(|| "signed Target token is absent".to_string())?;
                        let validated = super::jwt::compare(
                            rule,
                            source,
                            target,
                            context.clocks.case,
                            &field.key.bytes,
                            field.key.kid.as_deref(),
                        )
                        .map_err(|error| {
                            format!("authenticated JWT contract rejected: {error:?}")
                        })?;
                        super::jwt::companions::compare_pair(
                            rule,
                            [context.source_pointer, context.target_pointer],
                            [context.source_root, context.target_root],
                            &validated,
                        )
                        .map_err(|error| {
                            format!("authenticated JWT companion rejected: {error:?}")
                        })?;
                        if rule.ttl.as_deref() == Some(pointer) && context.source != context.target
                        {
                            return Err("JWT TTL is a stable business value".into());
                        }
                        Ok(LeafObservations {
                            time_validations: if token { validated.time_validations } else { 0 },
                            identities: if token {
                                std::iter::once(
                                    super::jwt::identity_pair(rule, source, target).map_err(
                                        |error| format!("JWT identity rejected: {error:?}"),
                                    )?,
                                )
                                .chain(validated.nonces.iter().map(|nonce| {
                                    crate::value_contract::identities::IdentityPair {
                                        position: None,
                                        source: serde_json::to_string(&nonce.source)
                                            .expect("validated nonce string"),
                                        target: serde_json::to_string(&nonce.target)
                                            .expect("validated nonce string"),
                                    }
                                }))
                                .collect()
                            } else {
                                vec![]
                            },
                            nonces: if token {
                                validated
                                    .nonces
                                    .into_iter()
                                    .map(|nonce| {
                                        NonceIdentity::new(
                                            nonce.claim,
                                            &nonce.source,
                                            &nonce.target,
                                        )
                                    })
                                    .collect()
                            } else {
                                vec![]
                            },
                            ..Default::default()
                        })
                    }),
                ));
            }
        }
        let mut verified = callbacks
            .iter()
            .map(|(id, pointer, verifier)| VerifiedField {
                rule_id: id,
                pointer,
                verifier: verifier.as_ref(),
            })
            .collect::<Vec<_>>();
        verified.extend(self.identities.body_fields());
        let protocol_checks = global
            .map(|plan| crate::value_contract::global_protocol::checks(plan, source))
            .transpose()?;
        if let Some(checks) = &protocol_checks {
            verified.extend(
                checks
                    .fields()
                    .into_iter()
                    .filter(|field| !identity_owned.contains(field.pointer)),
            );
        }
        let metadata = match global {
            Some(plan) => {
                traffic_policy_value::auth::Metadata::for_plan(&json::PolicyMetadata, plan)
            }
            None => traffic_policy_value::auth::Metadata::new(&json::PolicyMetadata, None),
        };
        let mut result = json::compare_with_verified_metadata(
            source,
            target,
            &fields,
            &generated,
            &verified,
            clocks,
            metadata.rules(),
        );
        result.evaluated.extend(self.codec_ids.iter().cloned());
        Ok(result)
    }
}

pub fn source_request_body(request: &Value) -> Option<Value> {
    crate::policy::runtime::case_condition::request_body(request)
}
