//! Native response assertions share traversal, strict remainder and staged bindings.
pub(super) mod body;
mod header_jwt;
pub(super) mod response_identity;
#[cfg(test)]
mod tests;
pub use body::{compare_body, compare_header};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result};
use serde_json::Value;

use crate::policy::native::{GeneratedResponse, NativeEffect};
use crate::policy::runtime::native_crypto_key::EncryptionKeySnapshot;
use crate::policy::{CompiledNativeRule, CompiledPolicy, CompiledRule};
use crate::value_codec::CodecPlan;
use crate::value_contract::json::{
    self, AnchorClocks, Comparison, Field, LeafContext, LeafObservations, NativeField,
    NonceIdentity, VerifiedField,
};
use response_identity::ResponseIdentities;

/// Only candidate payload failures can be published as response differences.
/// Malformed Source evidence and rule failures remain preparation errors.
#[derive(Debug)]
pub(super) enum TargetPayloadError {
    Envelope,
    Decode,
}
impl std::fmt::Display for TargetPayloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Envelope => "Source and Target response bodies use different envelopes",
            Self::Decode => "Target response body failed to decode using the Source codec",
        })
    }
}
impl std::error::Error for TargetPayloadError {}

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
    codec: Option<Arc<CodecPlan>>,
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
            compiled.rule.effect.is_response()
                && compiled.rule.matches_case(method, path, source_body)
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
            codec: traffic_policy_execution::encoded::prepared::selected(rules.iter().filter_map(
                |rule| {
                    rule.response_codec
                        .as_ref()
                        .map(|codec| (rule.rule.id.as_str(), &codec.plan))
                },
            ))?,
            codec_ids: vec![],
        };
        for compiled in rules {
            let rule = &compiled.rule;
            match &rule.effect {
                NativeEffect::ResponseGenerated(effect) => {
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
                    output.identities.insert(&rule.id, effect);
                }
                NativeEffect::ResponseBody(_) if compiled.response_codec.is_some() => {
                    output.codec_ids.push(rule.id.clone());
                }
                _ => (),
            }
        }
        Ok(output)
    }

    pub(super) fn codec_id(&self) -> Option<&'static str> {
        self.codec.as_ref().map(|codec| codec.id())
    }

    fn payload_plan(&self, rules: &[&CompiledRule]) -> Result<Arc<CodecPlan>> {
        traffic_policy_execution::encoded::prepared::selected(
            self.codec.iter().map(|plan| ("", plan)).chain(
                rules
                    .iter()
                    .map(|rule| (rule.rule.id.as_str(), &rule.codec_plan)),
            ),
        )?
        .context("response has no value contracts")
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
        let codec = self.payload_plan(rules)?;
        use traffic_policy_content::body::response_payload;
        let (envelope, source_bytes) = response_payload(codec.prepared(), source);
        let source = codec.decode(source_bytes).with_context(|| {
            format!(
                "invalid recorded Source response for codec {:?}",
                codec.id()
            )
        })?;
        let (actual_envelope, target_bytes) = response_payload(codec.prepared(), target);
        anyhow::ensure!(envelope == actual_envelope, TargetPayloadError::Envelope);
        let decoded_target = (target_bytes != source_bytes)
            .then(|| codec.decode(target_bytes))
            .transpose()
            .context(TargetPayloadError::Decode)?;
        let target = decoded_target.as_ref().unwrap_or(&source);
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
        let positional =
            global.is_some_and(crate::policy::CompiledJsonPolicy::infers_positional_identities);
        let project = |document: &crate::value_codec::DecodedValue| {
            let mut selected =
                crate::value_contract::encoded::comparison_paths(&document.logical, rules)?;
            selected.extend(paths.iter().cloned());
            Ok::<_, anyhow::Error>(selected)
        };
        let source_view = source.projected_comparison_view(&project(&source)?, positional)?;
        let target_view = decoded_target
            .as_ref()
            .map(|decoded| decoded.projected_comparison_view(&project(decoded)?, positional))
            .transpose()?;
        let mut compared = self.compare_values_global(
            &source_view,
            target_view.as_deref().unwrap_or(&source_view),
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
            self.payload_plan(rules)?.id() == "json",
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
