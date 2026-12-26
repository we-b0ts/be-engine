//! API declarations bind codecs and crypto locations to existing native owners.
//! Ordinary plaintext formats remain in the carrier-independent JSON plan.
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Deserializer, Serialize};
use serde_yaml::{Mapping, Value};
use sha2::{Digest, Sha256};

use super::signatures::declarations::{JwtResponse, Request};
use crate::native::{
    CipherEnvelope, EncryptionKey, GeneratedEffect, GeneratedResponse, Proven,
    ResponseIdentityEffect,
};
use crate::{NativeEffect, NativeMatch, NativeRule, PolicyRule, Proof, SignatureDefinition};

pub const PREFIX: &str = "api.binding.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocxDefinition {
    pub fields: Vec<DocxTimestamp>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DocxTimestamp {
    pub kind: TimestampKind,
    pub part: String,
    pub element: String,
    pub format: crate::TimestampFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<Proof>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimestampKind {
    Timestamp,
}

pub struct ApiDefinitions(BTreeMap<String, Api>);
impl<'de> Deserialize<'de> for ApiDefinitions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        crate::strict_map::unique_map(deserializer).map(Self)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Api {
    #[serde(default)]
    pub request: Option<Request>,
    #[serde(default)]
    pub response: Option<Response>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    #[serde(default, deserialize_with = "crate::strict_map::unique_map")]
    pub json: BTreeMap<String, ResponseJson>,
    #[serde(default, deserialize_with = "crate::strict_map::unique_map")]
    pub headers: BTreeMap<String, ResponseHeader>,
    #[serde(default)]
    pub body: Option<BodyBinding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BodyBinding {
    pub codec: crate::Codec,
    #[serde(default)]
    pub proof: Option<Proof>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecodedJson {
    pub encoding: CipherBinding,
    #[serde(default)]
    pub proof: Option<Proof>,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum ResponseJson {
    Signature(JwtResponse),
    Decoded(DecodedJson),
    Identity(ResponseIdentity),
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum ResponseHeader {
    Signature(JwtResponse),
    Date(HeaderDate),
    Identity(ResponseIdentity),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseIdentity {
    pub kind: IdentityKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<Proof>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityKind {
    Identity,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CipherBinding {
    pub envelope: CipherEnvelope,
    pub key: EncryptionKey,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderDate {
    pub kind: DateKind,
    #[serde(default)]
    pub parameter: Option<String>,
    pub format: String,
    #[serde(default)]
    pub proof: Option<Proof>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DateKind {
    Date,
}

pub fn lower(
    api: &str,
    effect: Value,
    proof: Option<&Proof>,
    context: &crate::AuthoringContext<'_>,
) -> Result<NativeRule> {
    ensure!(
        api != "*",
        "response bindings require a concrete API selector"
    );
    let mut rule = serde_yaml::to_value(NativeRule {
        id: "api.binding.pending".into(),
        selector: NativeMatch {
            api: Some(api.into()),
            ..Default::default()
        },
        effect: NativeEffect::ResponseGenerated(GeneratedEffect {
            fields: BTreeMap::new(),
        }),
        proof: proof.cloned(),
        when: None,
    })?;
    rule["effect"] = effect;
    super::walk::expand_rule(&mut rule, None)?;
    let mut rule: NativeRule = serde_yaml::from_value(rule)?;
    let mut semantic = crate::native_semantics(&rule)?;
    semantic
        .as_object_mut()
        .expect("native object")
        .remove("id");
    rule.id = format!(
        "{PREFIX}{:x}",
        Sha256::digest(serde_json::to_vec(&semantic)?)
    );
    context.compile_native(&rule)?;
    Ok(rule)
}

fn lower_identity(
    api: &str,
    effect: ResponseIdentityEffect,
    declaration: ResponseIdentity,
    context: &crate::AuthoringContext<'_>,
) -> Result<Value> {
    let IdentityKind::Identity = declaration.kind;
    Ok(serde_yaml::to_value(lower(
        api,
        serde_yaml::to_value(NativeEffect::ResponseIdentity(effect))?,
        declaration.proof.as_ref(),
        context,
    )?)?)
}

pub fn expand(
    entries: Option<ApiDefinitions>,
    definitions: &BTreeMap<String, SignatureDefinition>,
    docx: Option<&DocxDefinition>,
    context: &crate::AuthoringContext<'_>,
) -> Result<Vec<Value>> {
    let Some(ApiDefinitions(entries)) = entries else {
        ensure!(
            docx.is_none(),
            "docx.fields requires an API body codec binding"
        );
        return Ok(vec![]);
    };
    ensure!(entries.len() <= 1024, "API declarations exceed 1024 APIs");
    if let Some(docx) = docx {
        ensure!(
            (1..=128).contains(&docx.fields.len()),
            "DOCX requires 1..128 fields"
        );
        let mut fields = BTreeSet::new();
        for field in &docx.fields {
            ensure!(
                fields.insert((&field.part, &field.element)),
                "duplicate DOCX timestamp position"
            );
        }
    }
    let mut signatures = Mapping::new();
    let mut output = vec![];
    let mut docx_bound = false;
    for (api, entry) in entries {
        let before = output.len();
        let mut crypto = Mapping::new();
        if let Some(request) = entry.request {
            crypto.insert("request".into(), serde_yaml::to_value(request)?);
        }
        if let Some(response) = entry.response {
            ensure!(
                response.json.len() <= 128 && response.headers.len() <= 128,
                "API response positions exceed bounds"
            );
            let mut crypto_response = Mapping::new();
            let mut json = Mapping::new();
            for (pointer, value) in response.json {
                match value {
                    ResponseJson::Decoded(decoded) => {
                        let effect = NativeEffect::ResponseGenerated(GeneratedEffect {
                            fields: BTreeMap::from([(
                                pointer,
                                Proven {
                                    contract: GeneratedResponse::EncryptedJson {
                                        envelope: decoded.encoding.envelope,
                                        key: decoded.encoding.key,
                                        fields: BTreeMap::new(),
                                    },
                                    proof: decoded.proof.clone(),
                                },
                            )]),
                        });
                        output.push(serde_yaml::to_value(lower(
                            &api,
                            serde_yaml::to_value(effect)?,
                            decoded.proof.as_ref(),
                            context,
                        )?)?);
                    }
                    ResponseJson::Signature(signature) => {
                        json.insert(pointer.into(), serde_yaml::to_value(signature)?);
                    }
                    ResponseJson::Identity(declaration) => {
                        output.push(lower_identity(
                            &api,
                            ResponseIdentityEffect::Json { pointer },
                            declaration,
                            context,
                        )?);
                    }
                }
            }
            if !json.is_empty() {
                crypto_response.insert("json".into(), json.into());
            }
            let mut headers = Mapping::new();
            let mut header_names = BTreeSet::new();
            for (header, value) in response.headers {
                let header = hyper::header::HeaderName::from_bytes(header.as_bytes())?
                    .as_str()
                    .to_owned();
                ensure!(
                    header_names.insert(header.clone()),
                    "duplicate case-insensitive API response header"
                );
                match value {
                    ResponseHeader::Date(date) => {
                        let DateKind::Date = date.kind;
                        let mut effect = Mapping::new();
                        effect.insert("kind".into(), "response_header_date".into());
                        effect.insert("header".into(), header.into());
                        effect.insert("format".into(), date.format.into());
                        if let Some(parameter) = date.parameter {
                            effect.insert("parameter".into(), parameter.into());
                        }
                        output.push(serde_yaml::to_value(lower(
                            &api,
                            effect.into(),
                            date.proof.as_ref(),
                            context,
                        )?)?);
                    }
                    ResponseHeader::Signature(signature) => {
                        headers.insert(header.into(), serde_yaml::to_value(signature)?);
                    }
                    ResponseHeader::Identity(declaration) => {
                        output.push(lower_identity(
                            &api,
                            ResponseIdentityEffect::Header { header },
                            declaration,
                            context,
                        )?);
                    }
                }
            }
            if !headers.is_empty() {
                crypto_response.insert("headers".into(), headers.into());
            }
            if let Some(body) = response.body {
                let mut effect = Mapping::new();
                effect.insert("kind".into(), "response_body".into());
                if body.codec.id() == "docx" {
                    ensure!(
                        body.codec.configuration().is_null(),
                        "DOCX options belong in root docx.fields"
                    );
                    let docx = docx.context("DOCX body binding requires root docx.fields")?;
                    docx_bound = true;
                    effect.insert("codec".into(), "docx".into());
                    effect.insert("fields".into(), serde_yaml::to_value(&docx.fields)?);
                } else {
                    let codec = crate::native::BodyCodec::Registered {
                        payload: body.codec,
                    };
                    effect.insert("codec".into(), serde_yaml::to_value(codec)?);
                    effect.insert("fields".into(), Value::Sequence(Vec::new()));
                }
                output.push(serde_yaml::to_value(lower(
                    &api,
                    effect.into(),
                    body.proof.as_ref(),
                    context,
                )?)?);
            }
            if !crypto_response.is_empty() {
                crypto.insert("response".into(), crypto_response.into());
            }
        }
        ensure!(
            !crypto.is_empty() || output.len() > before,
            "API declaration has no positions"
        );
        if !crypto.is_empty() {
            signatures.insert(api.into(), crypto.into());
        }
    }
    ensure!(
        docx.is_none() || docx_bound,
        "docx.fields requires an API body codec binding"
    );
    let signatures = if signatures.is_empty() {
        None
    } else {
        Some(serde_yaml::from_value(signatures.into())?)
    };
    output.extend(super::signatures::expand(signatures, definitions, context)?);
    ensure!(
        output.len() <= 4096,
        "API declarations exceed 4096 positions"
    );
    Ok(output)
}

pub fn generated(rule: &PolicyRule) -> bool {
    rule.id().starts_with(PREFIX)
}

pub fn mapping<'a>(parent: &'a mut Mapping, key: &str) -> Result<&'a mut Mapping> {
    parent
        .entry(key.into())
        .or_insert_with(|| Value::Mapping(Mapping::new()))
        .as_mapping_mut()
        .with_context(|| format!("API {key} requires a mapping"))
}

pub fn compact(
    rule: &PolicyRule,
    root: &mut Mapping,
    context: &crate::AuthoringContext<'_>,
) -> Result<bool> {
    let Some(native) = rule.as_native().filter(|_| generated(rule)) else {
        return Ok(false);
    };
    let Some(api) = &native.selector.api else {
        return Ok(false);
    };
    let mut clean = serde_yaml::to_value(native)?;
    super::walk::compact_rule(&mut clean, None)?;
    let canonical = lower(api, clean["effect"].clone(), None, context)?;
    if crate::native_semantics(native)? != crate::native_semantics(&canonical)? {
        return Ok(false);
    }
    let (collection, name, value) = match &native.effect {
        NativeEffect::ResponseIdentity(effect) => {
            let (collection, name) = match effect {
                ResponseIdentityEffect::Json { pointer } => ("json", pointer),
                ResponseIdentityEffect::Header { header } => ("headers", header),
            };
            let value = serde_yaml::to_value(ResponseIdentity {
                kind: IdentityKind::Identity,
                proof: native.proof.clone(),
            })?;
            (Some(collection), name.clone(), value)
        }
        NativeEffect::ResponseGenerated(effect) if effect.fields.len() == 1 => {
            let (pointer, field) = effect.fields.iter().next().expect("one field");
            let GeneratedResponse::EncryptedJson {
                envelope,
                key,
                fields,
            } = &field.contract
            else {
                return Ok(false);
            };
            if !fields.is_empty() {
                return Ok(false);
            }
            let mut encoding = Mapping::new();
            encoding.insert("envelope".into(), serde_yaml::to_value(envelope)?);
            encoding.insert("key".into(), serde_yaml::to_value(key)?);
            let mut decoded = Mapping::new();
            decoded.insert("encoding".into(), encoding.into());
            (Some("json"), pointer.clone(), Value::Mapping(decoded))
        }
        NativeEffect::ResponseHeaderDate(effect) => {
            let mut value = Mapping::new();
            value.insert("kind".into(), "date".into());
            value.insert("format".into(), effect.format.clone().into());
            if let Some(parameter) = &effect.parameter {
                value.insert("parameter".into(), parameter.clone().into());
            }
            (Some("headers"), effect.header.clone(), value.into())
        }
        NativeEffect::ResponseBody(crate::native::BodyEffect {
            codec: crate::native::BodyCodec::Registered { payload },
            ..
        }) => {
            let mut body = Mapping::new();
            body.insert("codec".into(), serde_yaml::to_value(payload)?);
            (None, "body".into(), Value::Mapping(body))
        }
        NativeEffect::ResponseBody(effect) if effect.codec == crate::native::BodyCodec::Docx => {
            let mut declaration = Mapping::new();
            declaration.insert("fields".into(), clean["effect"]["fields"].clone());
            let declaration = Value::Mapping(declaration);
            if let Some(existing) = root.get("docx") {
                if existing != &declaration {
                    return Ok(false);
                }
            } else {
                root.insert("docx".into(), declaration);
            }
            (None, "body".into(), serde_yaml::from_str("{codec: docx}")?)
        }
        _ => return Ok(false),
    };
    let response = mapping(mapping(mapping(root, "api")?, api)?, "response")?;
    let positions = if let Some(collection) = collection {
        mapping(response, collection)?
    } else {
        response
    };
    ensure!(
        !positions.contains_key(&name),
        "duplicate API response binding"
    );
    positions.insert(name.into(), value);
    Ok(true)
}
