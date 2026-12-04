use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

pub const DEFAULT_FAKE_CIDR: &str = "198.19.0.0/16";
pub const DEFAULT_BODY_LIMIT_BYTES: usize = crate::dependency::http_limits::MAX_BODY_BYTES;

mod allowed_unused_http;
pub mod api_catalog;
pub mod api_trigger;
mod artifacts;
pub mod background_feedback;
mod background_memcached_feedback;
mod background_mysql_feedback;
mod background_redis_feedback;
mod capture;
mod case_limits;
mod dns;
mod document;
pub mod edit;
mod feedback;
mod http_gateway;
mod http_response_rewrite;
pub mod initialization;
mod managed_fields;
pub mod mysql_tables;
pub mod native_policy;
pub mod process_owned_dependencies;
mod recording;
pub mod reviewed_requests;
pub mod rule_document;
pub mod source_traffic_policy;
mod unified_policy_path;
pub mod upstream_routes;
pub use unified_policy_path::resolve_unified_policy_root;
pub use unified_policy_path::{REVIEWED_POLICY_PATH, resolve_unified_policy_path};
pub use upstream_routes::{KubernetesConfig, UpstreamRouteConfig, UpstreamTransportConfig};

pub use allowed_unused_http::{
    AllowedUnusedHttpHostFeedback, AllowedUnusedHttpHostPlan, AllowedUnusedHttpHostReport,
    plan_allowed_unused_http_hosts,
};
pub use api_trigger::{
    ApiCaptureOperation, ApiCaptureProtocol, ApiTriggerCapture, ApiTriggerKind,
    ApiTriggerRedisScript, ApiTriggerSource,
};
pub use artifacts::ArtifactsConfig;
pub use background_feedback::{
    BackgroundDependencyFeedback, BackgroundDependencyPlan, BackgroundDependencyReport,
    plan_background_dependency,
};
pub use background_memcached_feedback::{
    BreezeMemcachedBackgroundDependencyFeedback, BreezeMemcachedBackgroundDependencyPlan,
    BreezeMemcachedBackgroundDependencyReport, plan_breeze_memcached_background_dependency,
};
pub use background_mysql_feedback::{
    MysqlBackgroundDependencyFeedback, MysqlBackgroundDependencyPlan,
    MysqlBackgroundDependencyReport, plan_mysql_background_dependency,
};
pub use background_redis_feedback::{
    RedisBackgroundDependencyFeedback, RedisBackgroundDependencyPlan,
    RedisBackgroundDependencyReport, plan_redis_background_dependency,
};
pub use capture::{CaptureConfig, CaptureProtocol};
pub use case_limits::HttpGatewayCaseLimitsConfig;
pub use dns::DnsMockConfig;
pub use feedback::validate_case_path_pattern;
pub use feedback::{
    CasePathPatternAuthority, CasePathPatternFeedback, CasePathPatternPlan, CasePathPatternReport,
    plan_case_path_pattern_feedback,
};
pub use http_gateway::{HttpGatewayFallbackMode, HttpGatewayFixedResponseConfig};
pub use http_response_rewrite::{
    HttpResponseRewriteConfig, HttpResponseRewritePluginConfig, HttpResponseRewriteRuleConfig,
};
pub use initialization::{DEFAULT_HTTP_BACKEND_PORT, DEFAULT_HTTP_GATEWAY_PORT};
pub use mysql_tables::MysqlTableSeries;
pub use process_owned_dependencies::{
    BackgroundDependencyRuleConfig, MysqlBackgroundSelector, MysqlBackgroundTableSeries,
    RedisKeyPatternConfig,
};
pub use recording::{
    RecordingAccessPolicy, RecordingAccessRuleConfig, RecordingAccessRuleEffect, RecordingConfig,
    TrafficJsonlMode,
};
pub use source_traffic_policy::SourceTrafficPolicyConfig;
pub const DEFAULT_DNS_MOCK_PORT: u16 = 4_053;
pub const DEFAULT_TCP_GATEWAY_PORT: u16 = 4_001;
pub const DEFAULT_UDP_GATEWAY_PORT: u16 = 4_002;

pub const DEFAULT_DNS_MOCK_LISTEN: &str = "127.0.0.153:4053";
pub const DEFAULT_TCP_GATEWAY_LISTEN: &str = "127.0.0.1:4001";
pub const DEFAULT_UDP_GATEWAY_LISTEN: &str = "127.0.0.1:4002";

#[derive(Debug, Clone, Default)]
pub struct AppConfig {
    pub capture: Option<CaptureConfig>,
    pub artifacts: Option<ArtifactsConfig>,
    pub dns_mock: DnsMockConfig,
    pub upstream_routes: Vec<UpstreamRouteConfig>,
    pub kubernetes: KubernetesConfig,
    pub tcp_gateway: TcpGatewayConfig,
    pub udp_gateway: UdpGatewayConfig,
    pub http: HttpConfig,
    pub http_response_rewrite: HttpResponseRewriteConfig,
    pub http_gateway: HttpGatewayConfig,
    pub mysql: MysqlConfig,
    pub recording: RecordingConfig,
    pub tls: TlsConfig,
    pub process_owned_dependencies: Vec<BackgroundDependencyRuleConfig>,
    pub process_dependency_tasks: std::collections::BTreeMap<String, String>,
    pub async_api: std::collections::BTreeMap<String, crate::policy::AsyncApiRules>,
    /// Already admitted policy identity, used only for optional recording-time indexes.
    pub global_projection_policy: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct TcpGatewayConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
    pub backlog: u32,
    pub record_http: bool,
    pub mitm_https: bool,
    pub https_ports: Vec<u16>,
    #[serde(skip_serializing_if = "TcpProtocolDetectionConfig::is_default")]
    pub protocol_detection: TcpProtocolDetectionConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct TcpProtocolDetectionConfig {
    pub enabled: bool,
    pub redis_port_hints: Vec<u16>,
    pub memcached_port_hints: Vec<u16>,
    pub kafka_port_hints: Vec<u16>,
    pub overrides: Vec<TcpProtocolOverrideConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct TcpProtocolOverrideConfig {
    pub host: String,
    pub port: u16,
    pub protocol: TcpApplicationProtocol,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TcpApplicationProtocol {
    Redis,
    Memcached,
    Kafka,
    #[cfg(any())]
    Motan,
    Raw,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct UdpGatewayConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
    pub forward: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct HttpConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct HttpGatewayConfig {
    pub enabled: bool,
    /// Enable bounded HTTP streams and Socket.IO sessions.
    pub record_streaming: bool,
    /// Opt in to raw response streaming; binary downloads otherwise stay ordinary HTTP.
    pub record_raw_streaming: bool,
    pub interaction: crate::interaction::policy::InteractionPolicy,
    pub listen: SocketAddr,
    pub matched_upstream: String,
    /// Common deadline for ordinary HTTP and streaming requests, including the body.
    pub request_timeout_ms: u64,
    pub fallback_upstream: String,
    pub fallback_mode: HttpGatewayFallbackMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_response: Option<HttpGatewayFixedResponseConfig>,
    pub preserve_host: bool,
    pub ready: HttpGatewayReadyConfig,
    pub per_api_case_limits: HttpGatewayCaseLimitsConfig,
    #[serde(skip)]
    pub case_path_patterns: Vec<String>,
    #[serde(skip)]
    pub allowed_unused_http_hosts: Vec<String>,
    pub exclude_rules: Vec<HttpGatewayRuleConfig>,
    pub rules: Vec<HttpGatewayRuleConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct HttpGatewayReadyConfig {
    pub enabled: bool,
    pub path: String,
    pub success_status: u16,
    pub interval_ms: u64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct HttpGatewayRuleConfig {
    pub name: Option<String>,
    pub hosts: Vec<String>,
    pub methods: Vec<String>,
    /// Exact URI paths, excluding the query string; combined with other filters.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    pub path_prefixes: Vec<String>,
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct MysqlConfig {
    pub enabled: bool,
    pub record_raw_packets: bool,
    pub routes: Vec<MysqlRouteConfig>,
    pub listen: SocketAddr,
    pub upstream: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct MysqlRouteConfig {
    pub name: Option<String>,
    pub listen: SocketAddr,
    pub upstream: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct TlsConfig {
    pub ca_cert_path: PathBuf,
    pub ca_key_path: PathBuf,
}

impl AppConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        Self::load_for_recording(path, false)
    }

    /// Load effective settings for the requested managed recording mode.
    pub fn load_for_recording(path: impl AsRef<Path>, session_events: bool) -> Result<Self> {
        let path = path.as_ref();
        let mut config = Self::read_static(path)?;
        config.recording.session_events = session_events;
        let rules_path = resolve_unified_policy_path(path)?;
        let (rules, fingerprints) = SourceTrafficPolicyConfig::load_with_fingerprints(&rules_path)?;
        let catalog = if config.recording.session_events {
            None
        } else {
            api_catalog::ApiCatalog::load(&path.with_file_name(api_catalog::FILE_NAME))?
        };
        let mut config = config.with_source_policy(path, &rules, catalog.as_ref())?;
        config.global_projection_policy = Some(fingerprints.full);
        Ok(config)
    }

    /// Validate the effective recorder after applying a prospective policy.
    /// Static settings can refer to paths owned by that policy.
    pub fn load_with_source_policy(
        path: impl AsRef<Path>,
        rules: &SourceTrafficPolicyConfig,
    ) -> Result<Self> {
        let path = path.as_ref();
        let catalog = api_catalog::ApiCatalog::load(&path.with_file_name(api_catalog::FILE_NAME))?;
        Self::read_static(path)?.with_source_policy(path, rules, catalog.as_ref())
    }

    /// Validate the complete recorder configuration with an unpublished API catalog.
    pub fn load_with_api_catalog(
        path: &Path,
        rules: &SourceTrafficPolicyConfig,
        catalog: &api_catalog::ApiCatalog,
    ) -> Result<Self> {
        Self::read_static(path)?.with_source_policy(path, rules, Some(catalog))
    }

    fn with_source_policy(
        mut self,
        path: &Path,
        rules: &SourceTrafficPolicyConfig,
        catalog: Option<&api_catalog::ApiCatalog>,
    ) -> Result<Self> {
        rules.apply_to(&mut self)?;
        if self.recording.session_events {
            self.clear_case_capture_settings();
        } else if let Some(catalog) = catalog {
            self.http_gateway.case_path_patterns = catalog.case_paths();
        }
        self.validate()
            .with_context(|| format!("invalid config {}", path.display()))?;
        Ok(self)
    }

    pub fn clear_case_capture_settings(&mut self) {
        self.http_gateway.case_path_patterns.clear();
        self.http_gateway.per_api_case_limits.overrides.clear();
        self.process_owned_dependencies.clear();
        self.process_dependency_tasks.clear();
        self.async_api.clear();
    }

    fn parse_static(path: &Path, raw: &str) -> Result<Self> {
        managed_fields::reject_inline(path, raw)?;
        let document: RecorderConfigDocument = serde_yaml::from_str(raw)
            .with_context(|| format!("failed to parse config {}", path.display()))?;
        Ok(document.recorder)
    }

    /// Read the explicit at-rest header policy without loading runtime rules.
    pub fn encrypted_request_header_names(path: &Path) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        struct HeaderPolicyDocument {
            #[serde(default)]
            recorder: AppConfig,
        }
        let raw = std::fs::read_to_string(path)?;
        managed_fields::reject_inline(path, &raw)?;
        let document: HeaderPolicyDocument = serde_yaml::from_str(&raw)
            .with_context(|| format!("failed to parse header policy {}", path.display()))?;
        document
            .recorder
            .recording
            .validate_request_header_encryption()?;
        Ok(document.recorder.recording.encrypt_request_headers)
    }

    pub fn load_static(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let config = Self::read_static(path)?;
        config
            .validate()
            .with_context(|| format!("invalid static config {}", path.display()))?;
        Ok(config)
    }

    fn read_static(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        Self::parse_static(path, &raw)
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_artifacts()?;
        upstream_routes::validate(self)?;
        self.recording.validate()?;
        process_owned_dependencies::validate(&self.process_owned_dependencies)?;
        self.http_response_rewrite.validate()?;
        http_gateway::validate_config(&self.http_gateway)?;
        allowed_unused_http::validate_config(&self.http_gateway)?;
        self.http_gateway
            .per_api_case_limits
            .validate(&self.http_gateway.case_path_patterns)?;
        if self.process_owned_dependencies.iter().any(|rule| {
            matches!(
                rule,
                BackgroundDependencyRuleConfig::Memcached { .. }
                    | BackgroundDependencyRuleConfig::Redis {
                        initial_load_timeout_ms: Some(_),
                        ..
                    }
            )
        }) && (!self.http_gateway.enabled || !self.http_gateway.ready.enabled)
        {
            bail!(
                "process-owned dependency initial-load observation requires an enabled HTTP gateway ready probe"
            );
        }
        if self.tcp_gateway.backlog == 0 || self.tcp_gateway.backlog > i32::MAX as u32 {
            bail!("tcp_gateway.backlog must be between 1 and {}", i32::MAX);
        }
        if self.http_response_rewrite.is_enabled()
            && (!self.dns_mock.enabled
                || !self.tcp_gateway.enabled
                || !self.tcp_gateway.record_http)
        {
            bail!(
                "http_response_rewrite requires dns_mock.enabled, tcp_gateway.enabled, and tcp_gateway.record_http"
            );
        }
        Ok(())
    }

    pub fn recording_output_dir(&self) -> PathBuf {
        self.artifacts
            .as_ref()
            .map(|artifacts| artifacts.root_dir.join("recordings"))
            .unwrap_or_else(|| self.recording.output_dir.clone())
    }

    pub fn override_per_api_case_limit_for_run(&mut self, limit: NonZeroUsize) {
        self.http_gateway
            .per_api_case_limits
            .override_for_run(limit);
    }

    fn validate_artifacts(&self) -> Result<()> {
        if let Some(artifacts) = &self.artifacts {
            artifacts.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct RecorderConfigDocument {
    recorder: AppConfig,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "127.0.0.1:8080"
                .parse()
                .expect("valid default http listen address"),
        }
    }
}

impl Default for TcpGatewayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: DEFAULT_TCP_GATEWAY_LISTEN
                .parse()
                .expect("valid default TCP gateway listen address"),
            backlog: 65_535,
            record_http: true,
            mitm_https: true,
            https_ports: Vec::new(),
            protocol_detection: TcpProtocolDetectionConfig::default(),
        }
    }
}

impl Default for TcpProtocolDetectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            redis_port_hints: vec![6379],
            memcached_port_hints: vec![11211],
            kafka_port_hints: vec![9092],
            overrides: Vec::new(),
        }
    }
}

impl TcpProtocolDetectionConfig {
    fn is_default(&self) -> bool {
        self == &Self::default()
    }
}

impl Default for UdpGatewayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: DEFAULT_UDP_GATEWAY_LISTEN
                .parse()
                .expect("valid default UDP gateway listen address"),
            forward: false,
        }
    }
}

impl Default for HttpGatewayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            record_streaming: false,
            record_raw_streaming: false,
            interaction: crate::interaction::policy::InteractionPolicy::default(),
            listen: "127.0.0.1:18080"
                .parse()
                .expect("valid default HTTP gateway listen address"),
            matched_upstream: "http://127.0.0.1:8081".to_string(),
            request_timeout_ms: 900_000,
            fallback_upstream: "http://127.0.0.1:8082".to_string(),
            fallback_mode: HttpGatewayFallbackMode::Upstream,
            fixed_response: None,
            preserve_host: true,
            ready: HttpGatewayReadyConfig::default(),
            per_api_case_limits: HttpGatewayCaseLimitsConfig::default(),
            case_path_patterns: Vec::new(),
            allowed_unused_http_hosts: Vec::new(),
            exclude_rules: Vec::new(),
            rules: Vec::new(),
        }
    }
}

impl Default for HttpGatewayReadyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: "/".to_string(),
            success_status: 200,
            interval_ms: 1000,
        }
    }
}

impl Default for MysqlConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            record_raw_packets: false,
            routes: Vec::new(),
            listen: "127.0.0.1:3307"
                .parse()
                .expect("valid default mysql listen address"),
            upstream: "127.0.0.1:3306".to_string(),
        }
    }
}

impl MysqlConfig {
    pub fn effective_routes(&self) -> Vec<MysqlRouteConfig> {
        if self.routes.is_empty() {
            vec![MysqlRouteConfig {
                name: Some("default".to_string()),
                listen: self.listen,
                upstream: self.upstream.clone(),
            }]
        } else {
            self.routes.clone()
        }
    }
}

impl Default for MysqlRouteConfig {
    fn default() -> Self {
        Self {
            name: None,
            listen: "127.0.0.1:3307"
                .parse()
                .expect("valid default mysql route listen address"),
            upstream: "127.0.0.1:3306".to_string(),
        }
    }
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            ca_cert_path: PathBuf::from(crate::repository::LOCAL_DATA_ROOT)
                .join("traffic-recorder-ca.pem"),
            ca_key_path: PathBuf::from(crate::repository::LOCAL_DATA_ROOT)
                .join("traffic-recorder-ca-key.pem"),
        }
    }
}

pub fn project_policy_path(target_root: &Path) -> Result<std::path::PathBuf> {
    let project = target_root.join(".traffic-e2e/project.yaml");
    if project.is_file() {
        crate::config::resolve_unified_policy_path(&project)
    } else {
        Ok(target_root.join(".traffic-e2e/policy.yaml"))
    }
}

pub use crate::project;

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn loads_example_project_config() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("config")
            .join("project.example.yaml");
        let temp = tempfile::tempdir().unwrap();
        let managed = temp.path().join(".traffic-e2e");
        std::fs::create_dir(&managed).unwrap();
        let project = managed.join("project.yaml");
        std::fs::copy(path, &project).unwrap();
        std::fs::write(
            managed.join("policy.yaml"),
            native_policy::empty_policy().unwrap(),
        )
        .unwrap();
        AppConfig::load(project).unwrap();
    }

    #[test]
    fn loads_example_source_traffic_policy() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("config")
            .join("policy.example.yaml");
        SourceTrafficPolicyConfig::load(path).unwrap();
    }

    #[test]
    fn prospective_policy_is_applied_before_validating_managed_path_references() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("project.yaml");
        std::fs::write(
            &path,
            "recorder:\n  http_gateway:\n    per_api_case_limits:\n      overrides:\n        /api/items/*: 2\n",
        )
        .unwrap();
        let mut policy = SourceTrafficPolicyConfig::empty();
        policy.http.case_path_patterns = vec!["/api/items/*".into()];
        let config = AppConfig::load_with_source_policy(&path, &policy).unwrap();
        assert_eq!(config.http_gateway.case_path_patterns, ["/api/items/*"]);

        policy.http.case_path_patterns.clear();
        let error = AppConfig::load_with_source_policy(&path, &policy).unwrap_err();
        assert!(format!("{error:#}").contains("must exactly match"));
    }

    #[test]
    fn rejects_coordinator_managed_values_in_project_yaml() {
        let directory = tempfile::tempdir().unwrap();
        for (name, yaml, field) in [
            (
                "case-pattern",
                "http_gateway:\n  rules:\n  - name: http-rule\n    case_path_patterns: [/api/*]\n",
                "case_path_patterns",
            ),
            (
                "unused-host",
                "recorder:\n  http_gateway:\n    rules:\n    - name: http-rule\n      allowed_unused_http_hosts: [example.com]\n",
                "allowed_unused_http_hosts",
            ),
            (
                "process-owned",
                "recording:\n  process_owned_dependencies: []\n",
                "process_owned_dependencies",
            ),
        ] {
            let path = directory.path().join(format!("{name}.yaml"));
            std::fs::write(&path, yaml).unwrap();
            let error = AppConfig::load(&path).unwrap_err().to_string();
            assert!(
                error.contains(field),
                "unexpected error for {field}: {error}"
            );
            assert!(error.contains("coordinator-managed"));
        }
    }

    #[test]
    fn rejects_standalone_recorder_yaml() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("project.yaml");
        std::fs::write(&path, "http:\n  enabled: false\n").unwrap();

        let error = AppConfig::load(&path).unwrap_err().to_string();

        assert!(error.contains("failed to parse config"), "{error}");
    }

    #[test]
    fn parses_minimal_config_with_defaults() {
        let config: AppConfig = toml::from_str(
            r#"
            [http]
            listen = "127.0.0.1:18080"
            "#,
        )
        .unwrap();

        assert_eq!(config.http.listen.to_string(), "127.0.0.1:18080");
        assert!(!config.http.enabled);
        assert!(!config.mysql.enabled);
        assert!(!config.mysql.record_raw_packets);
        assert_eq!(config.dns_mock.listen.port(), DEFAULT_DNS_MOCK_PORT);
        assert_eq!(config.tcp_gateway.listen.port(), DEFAULT_TCP_GATEWAY_PORT);
        assert_eq!(config.udp_gateway.listen.port(), DEFAULT_UDP_GATEWAY_PORT);
        assert_eq!(config.tcp_gateway.backlog, 65_535);
        assert_eq!(
            config.http_gateway.per_api_case_limits.default,
            case_limits::DEFAULT_MAX_CASES_PER_PATTERN
        );
        assert_eq!(config.recording.max_body_bytes, DEFAULT_BODY_LIMIT_BYTES);
        assert_eq!(
            config.recording.decoded_body_limit(),
            DEFAULT_BODY_LIMIT_BYTES
        );
        assert_eq!(config.recording.traffic_jsonl, TrafficJsonlMode::Full);
        assert_eq!(config.recording.jsonl_buffer_capacity_bytes, 256 * 1024);
        assert_eq!(config.recording.jsonl_flush_interval_ms, 1_000);
        assert_eq!(config.recording.writer_queue_capacity, 65_536);
        assert_eq!(config.recording.post_ready_settle_ms, 15_000);
        assert_eq!(config.recording.post_ready_max_wait_ms, 180_000);
        assert_eq!(config.recording.shutdown_case_drain_timeout_ms, 5_000);
        assert_eq!(config.recording.case_dependency_post_response_window_ms, 0);
        assert_eq!(config.recording.case_dependency_drain_timeout_ms, 5_000);
        assert_eq!(
            config.recording.access_policy,
            RecordingAccessPolicy::Unrestricted
        );
        assert!(config.recording.access_rules.is_empty());
        assert!(config.artifacts.is_none());
        assert_eq!(config.recording_output_dir(), PathBuf::from("./recordings"));
    }

    #[test]
    fn per_api_case_limit_override_applies_to_http_and_motan() {
        let mut config = AppConfig::default();

        config.override_per_api_case_limit_for_run(NonZeroUsize::new(5).unwrap());

        assert_eq!(config.http_gateway.per_api_case_limits.default, 5);
    }

    #[test]
    fn rejects_empty_artifact_root() {
        let config = AppConfig {
            artifacts: Some(ArtifactsConfig {
                root_dir: PathBuf::new(),
            }),
            ..Default::default()
        };

        let error = config.validate().unwrap_err();

        assert!(
            error
                .to_string()
                .contains("artifacts.root_dir must not be empty")
        );
    }

    #[test]
    fn parses_mysql_dns_routes() {
        let config: AppConfig = toml::from_str(
            r#"
            [mysql]
            enabled = true
            record_raw_packets = true

            [[mysql.routes]]
            name = "app-db"
            listen = "0.0.0.0:3306"
            upstream = "10.0.0.12:3306"
            "#,
        )
        .unwrap();

        let routes = config.mysql.effective_routes();
        assert!(config.mysql.record_raw_packets);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].name.as_deref(), Some("app-db"));
        assert_eq!(routes[0].listen.to_string(), "0.0.0.0:3306");
        assert_eq!(routes[0].upstream, "10.0.0.12:3306");
    }

    #[test]
    fn parses_tcp_protocol_detection_overrides() {
        let config: AppConfig = toml::from_str(
            r#"
            [tcp_gateway.protocol_detection]
            enabled = true
            redis_port_hints = [6379, 6380]
            memcached_port_hints = [11211]

            [[tcp_gateway.protocol_detection.overrides]]
            host = "cache.internal"
            port = 6380
            protocol = "redis"
            "#,
        )
        .unwrap();

        assert!(config.tcp_gateway.protocol_detection.enabled);
        assert_eq!(
            config.tcp_gateway.protocol_detection.redis_port_hints,
            vec![6379, 6380]
        );
        assert_eq!(config.tcp_gateway.protocol_detection.overrides.len(), 1);
        assert_eq!(
            config.tcp_gateway.protocol_detection.overrides[0].protocol,
            TcpApplicationProtocol::Redis
        );
        let rendered = serde_yaml::to_string(&config).unwrap();
        assert!(rendered.contains("protocol_detection:"));
        assert!(rendered.contains("host: cache.internal"));
    }

    #[test]
    fn rejects_invalid_tcp_gateway_backlog() {
        let mut config = AppConfig::default();
        config.tcp_gateway.backlog = 0;

        let error = config.validate().unwrap_err();

        assert_eq!(
            error.to_string(),
            format!("tcp_gateway.backlog must be between 1 and {}", i32::MAX)
        );
    }

    #[test]
    fn parses_http_gateway_rules() {
        let config: AppConfig = toml::from_str(
            r#"
            [http_gateway]
            enabled = true
            listen = "127.0.0.1:18080"
            matched_upstream = "http://127.0.0.1:9001"
            fallback_upstream = "http://127.0.0.1:9002"

            [http_gateway.ready]
            enabled = true
            path = "/"
            success_status = 200
            interval_ms = 1000

            [[http_gateway.rules]]
            name = "http-rule"
            hosts = ["api.example.com"]
            methods = ["GET", "POST"]
            path_prefixes = ["/api/"]
            headers = { "x-record" = "yes" }

            [[http_gateway.exclude_rules]]
            name = "exclude-health"
            methods = ["GET"]
            path_prefixes = ["/health"]

            [[http_gateway.rules]]
            name = "record-default-depth"
            path_prefixes = ["/default/"]
            "#,
        )
        .unwrap();
        config.validate().unwrap();

        assert!(config.http_gateway.enabled);
        assert!(config.http_gateway.ready.enabled);
        assert_eq!(config.http_gateway.ready.path, "/");
        assert_eq!(config.http_gateway.ready.success_status, 200);
        assert_eq!(config.http_gateway.ready.interval_ms, 1000);
        assert_eq!(config.http_gateway.rules.len(), 2);
        assert_eq!(config.http_gateway.exclude_rules.len(), 1);
        assert_eq!(
            config.http_gateway.exclude_rules[0].name.as_deref(),
            Some("exclude-health")
        );
        assert_eq!(
            config.http_gateway.exclude_rules[0].path_prefixes,
            vec!["/health".to_string()]
        );
        assert!(config.http_gateway.case_path_patterns.is_empty());
        assert!(config.http_gateway.allowed_unused_http_hosts.is_empty());
        assert_eq!(
            config.http_gateway.rules[0].headers["x-record"],
            "yes".to_string()
        );
    }

    #[test]
    fn parses_dns_mock_and_fake_ip_gateways() {
        let config: AppConfig = toml::from_str(
            r#"
            [dns_mock]
            enabled = true
            listen = "127.0.0.1:53"
            upstream_dns = "8.8.8.8:53"
            fake_cidr = "198.18.0.0/15"
            bypass_domains = ["preview-wss.internal.example.test", ".internal.example.com"]
            registry_path = "./recordings/test_fake_dns_registry.json"

            [dns_mock.hosts]
            "db-10-185-28-119.test" = ["10.185.28.119"]
            "multi-db.test" = ["10.0.0.1", "10.0.0.2"]

            [tcp_gateway]
            enabled = true
            listen = "127.0.0.1:15001"
            backlog = 4096
            record_http = true
            mitm_https = true
            https_ports = [443, 8443]

            [udp_gateway]
            enabled = true
            listen = "127.0.0.1:15002"
            forward = true
            "#,
        )
        .unwrap();

        assert!(config.dns_mock.enabled);
        assert!(config.tcp_gateway.enabled);
        assert!(config.udp_gateway.enabled);
        assert_eq!(config.tcp_gateway.backlog, 4096);
        assert!(config.tcp_gateway.mitm_https);
        assert_eq!(config.tcp_gateway.https_ports, vec![443, 8443]);
        assert_eq!(config.udp_gateway.listen.to_string(), "127.0.0.1:15002");
        assert!(config.udp_gateway.forward);
        assert_eq!(config.dns_mock.fake_cidr, "198.18.0.0/15");
        assert_eq!(
            config.dns_mock.bypass_domains,
            vec![
                "preview-wss.internal.example.test".to_string(),
                ".internal.example.com".to_string()
            ]
        );
        assert_eq!(
            config.dns_mock.registry_path,
            PathBuf::from("./recordings/test_fake_dns_registry.json")
        );
        assert_eq!(
            config.dns_mock.hosts["db-10-185-28-119.test"],
            vec!["10.185.28.119".parse::<Ipv4Addr>().unwrap()]
        );
        assert_eq!(config.dns_mock.hosts["multi-db.test"].len(), 2);
    }
}
