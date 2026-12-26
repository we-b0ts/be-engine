//! Assertion-only contracts and explicit structured-body field ownership.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{Literal, NonceClaim, Proven, SignatureAlgorithm, StartupKey};
use crate::{DurationUnit, Resource, TimestampFormat};

impl super::NativeEffect {
    pub fn is_response(&self) -> bool {
        matches!(
            self,
            Self::ResponseIdentity(_)
                | Self::ResponseGenerated(_)
                | Self::ResponseJwt(_)
                | Self::ResponseHeaderDate(_)
                | Self::ResponseBody(_)
        )
    }

    /// Interaction messages have their own assertion surface; headers remain HTTP.
    pub fn is_response_body(&self) -> bool {
        match self {
            Self::ResponseGenerated(_) | Self::ResponseBody(_) => true,
            Self::ResponseIdentity(ResponseIdentityEffect::Json { .. }) => true,
            Self::ResponseJwt(effect) => effect.location.is_none(),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "carrier", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResponseIdentityEffect {
    Json { pointer: String },
    Header { header: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseJwtEffect {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pointer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<ResponseJwtLocation>,
    pub algorithm: SignatureAlgorithm,
    pub signing_key: ResponseSigningKey,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nonces: Vec<Proven<ResponseNonceClaim>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_query_param: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(
        default = "default_expiry_format",
        skip_serializing_if = "is_default_expiry_format"
    )]
    pub expires_at_format: TimestampFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseJwtLocation {
    pub header: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseNonceClaim {
    pub pointer: String,
    pub format: super::NonceFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub echo_query_param: Option<String>,
}

impl From<NonceClaim> for ResponseNonceClaim {
    fn from(value: NonceClaim) -> Self {
        Self {
            pointer: value.pointer,
            format: value.format,
            echo_query_param: None,
        }
    }
}

fn default_expiry_format() -> TimestampFormat {
    TimestampFormat::Rfc3339
}
fn is_default_expiry_format(value: &TimestampFormat) -> bool {
    *value == default_expiry_format()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResponseSigningKey {
    Startup {
        source: StartupKey,
    },
    /// Recorded public keys are assertion oracles and cannot sign inbound requests.
    RecordedPublicKey {
        resource: Box<Resource>,
        sql: String,
        params: Vec<Literal>,
        column: String,
        json_pointer: String,
        kid_pointer: String,
        algorithm_pointer: String,
        kid: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderDateEffect {
    pub header: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter: Option<String>,
    pub format: String,
    #[serde(default = "utc_offset")]
    pub timezone: String,
}

fn utc_offset() -> String {
    "+00:00".into()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratedEffect {
    #[serde(deserialize_with = "crate::strict_map::unique_map")]
    pub fields: BTreeMap<String, Proven<GeneratedResponse>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GeneratedResponse {
    Uuid,
    UuidV4,
    Random {
        format: RandomEncoding,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        length: Option<usize>,
    },
    Template {
        template: String,
        #[serde(deserialize_with = "crate::strict_map::unique_map")]
        fields: BTreeMap<String, Proven<TemplateToken>>,
    },
    EncryptedJson {
        envelope: CipherEnvelope,
        key: EncryptionKey,
        #[serde(deserialize_with = "crate::strict_map::unique_map")]
        fields: BTreeMap<String, Proven<PlaintextContract>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateToken {
    pub format: RandomEncoding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoded_bytes: Option<usize>,
}

/// Cipher-only key resolution. JWT signing never consumes Source defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EncryptionKey {
    Startup {
        source: StartupKey,
    },
    StartupOrSourceDefault {
        source: StartupKey,
        fallback: SourceDefaultKey,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceDefaultKey {
    pub path: String,
    pub file_sha256: String,
    /// Half-open byte range containing the literal value in frozen Source.
    pub byte_range: [u64; 2],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RandomEncoding {
    Uuid,
    Hex,
    Base64,
    Base64url,
    Alphanumeric,
    Decimal,
    String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CipherEnvelope {
    Base64IvAesCbcPkcs7,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PlaintextContract {
    Unordered,
    Time(super::NativeTime),
    Duration {
        unit: DurationUnit,
        #[serde(skip)]
        anchor: crate::TimeAnchor,
    },
    UuidV4,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BodyEffect {
    pub codec: BodyCodec,
    pub fields: Vec<Proven<BodyField>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyCodec {
    Json,
    Protobuf,
    Hessian2,
    Docx,
    /// A provider-owned payload declaration for a concrete primary response.
    /// Keep this separate from the carrier-specific historical effects.
    #[serde(untagged)]
    Registered {
        payload: crate::Codec,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BodyField {
    /// A typed field projection. Repeated elements retain their wire order.
    Protobuf {
        field_path: Vec<u32>,
        alias: String,
        field_type: crate::ProtobufType,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        repeated: bool,
    },
    Unordered {
        selector: BodySelector,
    },
    JoinedString {
        selector: BodySelector,
        separator: String,
    },
    Timestamp {
        part: String,
        element: String,
        format: TimestampFormat,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BodySelector {
    Json {
        pointer: String,
    },
    Protobuf {
        field_path: Vec<u32>,
        alias: String,
        element_type: ProtobufElement,
    },
    Hessian2 {
        value_path: Vec<String>,
        alias: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtobufElement {
    Message,
    Int32,
    Int64,
    Uint32,
    Uint64,
    Sint32,
    Sint64,
    Bool,
    Enum,
    Fixed32,
    Sfixed32,
    Float,
    Fixed64,
    Sfixed64,
    Double,
    String,
}

impl From<ProtobufElement> for crate::ProtobufType {
    fn from(value: ProtobufElement) -> Self {
        use crate::ProtobufType as P;
        match value {
            ProtobufElement::String => P::String,
            ProtobufElement::Message => P::Message,
            ProtobufElement::Int32 => P::Int32,
            ProtobufElement::Int64 => P::Int64,
            ProtobufElement::Uint32 => P::Uint32,
            ProtobufElement::Uint64 => P::Uint64,
            ProtobufElement::Sint32 => P::Sint32,
            ProtobufElement::Sint64 => P::Sint64,
            ProtobufElement::Fixed32 => P::Fixed32,
            ProtobufElement::Fixed64 => P::Fixed64,
            ProtobufElement::Sfixed32 => P::Sfixed32,
            ProtobufElement::Sfixed64 => P::Sfixed64,
            ProtobufElement::Bool => P::Bool,
            ProtobufElement::Enum => P::Enum,
            ProtobufElement::Float => P::Float,
            ProtobufElement::Double => P::Double,
        }
    }
}

impl BodyEffect {
    /// Static capability and runtime decoding consume this same typed binding.
    pub fn value_codec(&self) -> anyhow::Result<Option<crate::Codec>> {
        use crate::{Codec, ProtobufCodec, ProtobufField};
        match &self.codec {
            BodyCodec::Registered { payload } => {
                anyhow::ensure!(
                    !matches!(
                        payload.id(),
                        "docx" | "hessian2" | "unknown" | "exact_bytes"
                    ) && !payload.id().chars().any(char::is_control),
                    "reserved or invalid response codec identity"
                );
                anyhow::ensure!(
                    self.fields.is_empty(),
                    "registered payloads declare their own field layout"
                );
                Ok(Some(payload.clone()))
            }
            BodyCodec::Json => Ok(Some(Codec::Json)),
            BodyCodec::Protobuf => {
                let mut fields = BTreeMap::new();
                for value in &self.fields {
                    let BodyField::Protobuf {
                        field_path,
                        alias,
                        field_type,
                        repeated,
                    } = &value.contract
                    else {
                        anyhow::bail!("Protobuf body requires a typed wire binding")
                    };
                    let field = ProtobufField {
                        field_path: field_path.clone(),
                        field_type: *field_type,
                        repeated: *repeated,
                    };
                    anyhow::ensure!(
                        fields.insert(alias.clone(), field).is_none(),
                        "duplicate native Protobuf alias"
                    );
                }
                let codec =
                    Codec::registered("protobuf", serde_json::to_value(ProtobufCodec { fields })?)?;
                Ok(Some(codec))
            }
            BodyCodec::Hessian2 | BodyCodec::Docx => Ok(None),
        }
    }
}
