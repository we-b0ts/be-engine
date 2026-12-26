//! Authoring section data independent of runtime preparation and key snapshots.
use crate::{GlobalField, POLICY_FORMAT};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonPolicy {
    #[serde(deserialize_with = "traffic_policy_schema::strict_map::unique_map")]
    pub fields: BTreeMap<String, GlobalField>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MysqlPolicy {
    #[serde(
        default,
        deserialize_with = "traffic_policy_schema::strict_map::unique_map"
    )]
    pub tables: BTreeMap<String, GlobalMysqlTable>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalMysqlTable {
    pub pattern: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub row_key: Vec<String>,
    #[serde(
        default,
        deserialize_with = "traffic_policy_schema::strict_map::unique_map"
    )]
    pub fields: BTreeMap<String, GlobalField>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisPolicy {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub dynamic_ttl_keys: BTreeSet<String>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "traffic_policy_schema::strict_map::unique_map"
    )]
    pub script_key_counts: BTreeMap<String, usize>,
    #[serde(
        default,
        deserialize_with = "traffic_policy_schema::strict_map::unique_map"
    )]
    pub keys: BTreeMap<String, GlobalField>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "traffic_policy_schema::strict_map::unique_map"
    )]
    pub key_identities: BTreeMap<String, GlobalField>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpPolicy {
    #[serde(
        default,
        deserialize_with = "traffic_policy_schema::strict_map::unique_map"
    )]
    pub headers: BTreeMap<String, GlobalField>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_metadata: Vec<traffic_protocol_http_rules::request_metadata::RequestMetadataRule>,
    #[serde(default, rename = "requests", skip_serializing_if = "Vec::is_empty")]
    pub request_sigv4: Vec<traffic_protocol_http_rules::request_sigv4::SigV4RequestRule>,
}
impl HttpPolicy {
    pub fn compile(&self, policies: &traffic_policy::PolicyRegistry) -> anyhow::Result<Self> {
        use anyhow::ensure;
        let mut headers = BTreeMap::new();
        traffic_protocol_http_rules::request_metadata::validate_rules(&self.request_metadata)?;
        traffic_protocol_http_rules::request_sigv4::validate_rules(&self.request_sigv4)?;
        ensure!(
            self.headers.len() <= 4096,
            "http.headers exceeds 4096 entries"
        );
        for (name, field) in &self.headers {
            ensure!(
                name.len() <= 256 && !name.contains('*'),
                "HTTP header strategy requires a bounded exact header name"
            );
            let name = http::header::HeaderName::from_bytes(name.as_bytes())?;
            ensure!(
                !traffic_protocol_http_rules::headers::is_framing_or_integrity(&name),
                "HTTP framing and integrity headers cannot declare value formats"
            );
            field.validate_with_registry(policies)?;
            ensure!(
                field.identity_patterns().is_empty(),
                "identity patterns require a decoded document field"
            );
            ensure!(
                matches!(
                    field,
                    GlobalField::Policy(_)
                        | GlobalField::Time { .. }
                        | GlobalField::Identity { .. }
                        | GlobalField::Duration { .. }
                ),
                "HTTP headers accept registered policies and time, identity or duration formats"
            );
            ensure!(
                headers
                    .insert(name.as_str().to_owned(), field.clone())
                    .is_none(),
                "HTTP header declarations repeat a case-insensitive name"
            );
        }
        Ok(Self {
            headers,
            request_metadata: self.request_metadata.clone(),
            request_sigv4: self.request_sigv4.clone(),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TrafficPolicy {
    pub format: String,
    pub source_revision: Option<String>,
    pub time: crate::TimePolicy,
    pub json: Option<crate::JsonPolicy>,
    pub mysql: Option<crate::MysqlPolicy>,
    pub redis: Option<crate::RedisPolicy>,
    pub http: Option<crate::HttpPolicy>,
    pub async_api: Option<BTreeMap<String, crate::AsyncApiRules>>,
    pub signatures: BTreeMap<String, crate::SignatureDefinition>,
    pub resources: BTreeMap<String, crate::ResourceDeclaration>,
    pub rules: Vec<crate::PolicyRule>,
}

impl Default for TrafficPolicy {
    fn default() -> Self {
        Self {
            format: POLICY_FORMAT.into(),
            source_revision: None,
            time: Default::default(),
            json: None,
            mysql: None,
            redis: None,
            http: None,
            async_api: None,
            signatures: BTreeMap::new(),
            resources: BTreeMap::new(),
            rules: Vec::new(),
        }
    }
}
