//! Online deployment settings over optional project Recorder configuration.

use crate::config::SourceTrafficPolicyConfig;
use crate::{
    AppConfig, ArtifactOwner, ArtifactsConfig, HttpGatewayFallbackMode,
    HttpGatewayFixedResponseConfig,
};
use anyhow::{Context, Result, ensure};
use clap::{Args, ValueEnum};
use std::{ffi::OsString, net::SocketAddr, num::NonZeroU32, path::PathBuf};
use traffic_model::recording::PYTHON_HASH_SEED_ENV;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CoordinationBackend {
    Redis,
}

#[derive(Clone, Copy)]
pub(super) enum PythonHashSeed {
    Fixed(u32),
    Random,
}

impl PythonHashSeed {
    pub(super) fn fixed(self) -> Option<u32> {
        match self {
            Self::Fixed(seed) => Some(seed),
            Self::Random => None,
        }
    }
}

impl std::str::FromStr for PythonHashSeed {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        if value == "random" {
            return Ok(Self::Random);
        }
        Ok(Self::Fixed(value.parse().context(
            "expected a seed between 0 and 4294967295 or random",
        )?))
    }
}

#[derive(Args)]
pub struct RecordOptions {
    /// Load Recorder settings, project.policy, and the sibling apis.yaml catalog.
    #[arg(
        long = "config",
        env = "TRAFFIC_E2E_PROJECT_CONFIG",
        value_name = "PATH"
    )]
    pub config_path: Option<PathBuf>,
    #[arg(skip)]
    pub(super) session_events: bool,
    #[arg(
        long,
        env = "TRAFFIC_E2E_RECORD_LISTEN",
        default_value = "0.0.0.0:4080"
    )]
    pub listen: SocketAddr,
    /// Optional gateway discovery and request reservation backend.
    #[arg(long, env = "TRAFFIC_E2E_RECORDING_COORDINATION", value_enum)]
    pub coordination: Option<CoordinationBackend>,
    /// Optional 14-digit UTC run identifier; generated atomically when omitted.
    #[arg(long, value_parser = parse_run_id)]
    pub run_id: Option<String>,
    /// Reachable HTTP origin published to gateways, including the exposed port.
    #[arg(long, env = "TRAFFIC_E2E_RECORD_URL", requires = "coordination")]
    pub advertise_url: Option<String>,
    /// Coordination Redis URL; independent of Source business Redis.
    #[arg(
        long,
        env = "TRAFFIC_E2E_RECORDING_REDIS_URL",
        hide_env_values = true,
        requires = "coordination"
    )]
    pub redis_url: Option<String>,
    #[arg(
        long,
        env = "TRAFFIC_E2E_RECORDING_PREFIX",
        default_value = "recording"
    )]
    pub prefix: String,
    #[arg(long, env = "TRAFFIC_E2E_RECORDING_URL_KEY")]
    pub url_key: Option<String>,
    #[arg(
        long,
        env = "TRAFFIC_E2E_RECORDER_LISTEN",
        default_value = "127.0.0.1:4081"
    )]
    pub recorder_listen: SocketAddr,
    #[arg(
        long,
        env = "TRAFFIC_E2E_SOURCE_ORIGIN",
        default_value = "http://127.0.0.1:8080"
    )]
    pub source_origin: String,
    #[arg(long, env = "TRAFFIC_E2E_SOURCE_READY_PATH")]
    pub ready_path: Option<String>,
    #[arg(
        long,
        env = "TRAFFIC_E2E_DATA_ROOT",
        default_value = "/data/traffic-e2e"
    )]
    pub data_root: PathBuf,
    /// Assign private storage and finalized recording runs to this numeric UID:GID.
    #[arg(long, env = "TRAFFIC_E2E_ARTIFACT_OWNER", value_name = "UID:GID")]
    pub artifact_owner: Option<ArtifactOwner>,
    #[arg(long, env = "TRAFFIC_E2E_SOURCE_WORKDIR", default_value = "/app")]
    pub source_workdir: PathBuf,
    /// Collect application observations from the managed Source.
    #[arg(long, env = "TRAFFIC_E2E_SOURCE_OBSERVATIONS")]
    pub source_observations: bool,
    /// Set Source PYTHONHASHSEED before launch. Fixed seeds are reused in Replay.
    #[arg(long, env = PYTHON_HASH_SEED_ENV, default_value = "1", value_name = "SEED")]
    pub(super) python_hash_seed: PythonHashSeed,
    /// Unified traffic-policy/v3; with --config it must name project.policy.
    #[arg(long, env = "TRAFFIC_E2E_POLICY", value_name = "PATH")]
    pub policy: Option<PathBuf>,
    /// Override project path selection for Redis gateway admission with a JSON file.
    #[arg(
        long,
        env = "TRAFFIC_E2E_API_POLICY",
        value_name = "PATH",
        requires = "coordination"
    )]
    pub api_policy: Option<PathBuf>,
    #[arg(long, env = "TRAFFIC_E2E_DNS_UPSTREAM")]
    pub dns_upstream: Option<SocketAddr>,
    #[arg(long, default_value = "300", value_parser = clap::value_parser!(u64).range(1..))]
    pub startup_timeout_seconds: u64,
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    pub request_timeout_seconds: Option<u64>,
    /// Override the project case limit; without project configuration it is unlimited.
    #[arg(long, env = "TRAFFIC_E2E_CASE_LIMIT")]
    pub case_limit: Option<std::num::NonZeroUsize>,
    /// Maximum in-flight ingress requests, including open streaming responses (default: 8).
    #[arg(long, env = "TRAFFIC_E2E_RECORDING_MAX_INFLIGHT_REQUESTS")]
    pub max_inflight_requests: Option<NonZeroU32>,
    /// Development only: disable fixed-identity DNS/fake-IP interception.
    #[arg(long)]
    pub no_interception: bool,
    #[arg(last = true, required = true, num_args = 1..)]
    pub source_command: Vec<OsString>,
}

impl RecordOptions {
    pub(super) fn storage_owner(&self) -> Result<ArtifactOwner> {
        let owner = match self.artifact_owner {
            Some(owner) => owner,
            None => ArtifactOwner::invoking()?,
        };
        ensure!(
            owner.uid() != crate::TRAFFIC_PROCESS_UID,
            "recording artifact owner cannot use the reserved Source UID"
        );
        ensure!(
            self.artifact_owner.is_none() || crate::local_interception::effective_uid() == 0,
            "--artifact-owner requires a root controller"
        );
        Ok(owner)
    }

    pub fn initialize_storage(&mut self) -> Result<String> {
        let owner = self.storage_owner()?;
        std::fs::create_dir_all(&self.data_root)?;
        self.data_root = self.data_root.canonicalize()?;
        super::source::prepare_recordings_root(&self.data_root, owner)?;
        let key = crate::platform::encryption_key::load_or_create(&self.data_root)?;
        owner.assign_path_to(&self.data_root.join(crate::repository::LOCAL_SECRETS_ROOT))?;
        owner.assign_path_to(
            &self
                .data_root
                .join(crate::repository::LOCAL_ENCRYPTION_KEY_PATH),
        )?;
        Ok(key)
    }

    pub(super) fn discovery_key(&self) -> String {
        self.url_key
            .clone()
            .unwrap_or_else(|| format!("{}:url", self.prefix))
    }

    pub(super) fn load_api_policy(
        &self,
        config: &AppConfig,
    ) -> Result<Option<super::api_policy::ApiPolicy>> {
        ensure!(
            self.api_policy.is_none() || self.coordination.is_some(),
            "--api-policy requires Redis coordination"
        );
        if self.coordination.is_none() {
            return Ok(None);
        }
        match &self.api_policy {
            Some(path) => super::api_policy::ApiPolicy::load(path),
            None => super::api_policy::ApiPolicy::from_gateway(&config.http_gateway),
        }
        .map(Some)
    }

    pub(super) fn ingress_capacity(&self, config: &AppConfig) -> NonZeroU32 {
        self.max_inflight_requests
            .or(config.recording.max_inflight_requests)
            .unwrap_or(NonZeroU32::new(8).unwrap())
    }

    pub(super) fn config(&self) -> Result<AppConfig> {
        ensure!(
            !self.source_command.is_empty(),
            "Source command is required"
        );
        if self.coordination.is_some() {
            ensure!(
                self.advertise_url.is_some(),
                "Redis coordination requires --advertise-url"
            );
            ensure!(
                self.redis_url.is_some(),
                "Redis coordination requires --redis-url"
            );
        }
        if let Some(run_id) = &self.run_id {
            parse_run_id(run_id).map_err(anyhow::Error::msg)?;
        }
        ensure!(
            self.discovery_key() != format!("{}:max-gateways", self.prefix)
                && self.discovery_key() != format!("{}:api-policy", self.prefix)
                && self.discovery_key() != format!("{}:api-counts", self.prefix)
                && self.discovery_key() != format!("{}:inflight", self.prefix)
                && !self
                    .discovery_key()
                    .starts_with(&format!("{}:gateway:", self.prefix))
                && !self
                    .discovery_key()
                    .starts_with(&format!("{}:inflight:", self.prefix)),
            "discovery key conflicts with coordination keys"
        );
        ensure!(
            self.recorder_listen.ip().is_loopback(),
            "recorder listener must be loopback-only"
        );
        ensure!(
            self.listen.port() != self.recorder_listen.port(),
            "adapter and recorder ports must differ"
        );
        let origin: hyper::Uri = self.source_origin.parse()?;
        brz_http_gateway::AdmissionTicket::new("validation", "validation")?
            .with_origin(origin.clone())?;
        ensure!(
            origin.host().is_some_and(|host| host == "localhost"
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())),
            "Source origin must be loopback-only"
        );
        ensure!(
            origin.port_u16().unwrap_or(80) != self.recorder_listen.port()
                && origin.port_u16().unwrap_or(80) != self.listen.port(),
            "Source port must differ from both HTTP listeners"
        );
        let mut config = if let Some(path) = &self.config_path {
            if let Some(policy) = &self.policy {
                let reference = crate::config::resolve_unified_policy_path(path)?;
                ensure!(
                    std::fs::canonicalize(policy)? == std::fs::canonicalize(reference)?,
                    "--policy must name the same file as project.policy when --config is supplied"
                );
            }
            AppConfig::load_for_recording(path, self.session_events)?
        } else {
            let mut config = AppConfig::default();
            config.http_gateway.per_api_case_limits.default = usize::MAX;
            config.recording.encrypt_request_headers =
                vec!["authorization".to_owned(), "cookie".to_owned()];
            config.recording.redact_headers = vec!["proxy-authorization".to_owned()];
            config.recording.shutdown_case_drain_timeout_ms = 60_000;
            config.dns_mock.enabled = true;
            config.tcp_gateway.enabled = true;
            config.udp_gateway.enabled = true;
            config.udp_gateway.forward = true;
            config.dns_mock.upstream_dns = system_dns();
            if let Some(path) = &self.policy {
                let (rules, fingerprints) =
                    SourceTrafficPolicyConfig::load_with_fingerprints(path)?;
                rules.apply_to(&mut config)?;
                use crate::config::api_catalog::{ApiCatalog, FILE_NAME};
                if !self.session_events
                    && let Some(catalog) = ApiCatalog::load(&path.with_file_name(FILE_NAME))?
                {
                    config.http_gateway.case_path_patterns = catalog.case_paths();
                }
                config.global_projection_policy = Some(fingerprints.full);
            }
            config
        };
        config.artifacts = Some(ArtifactsConfig {
            root_dir: self.data_root.join(crate::repository::LOCAL_ARTIFACTS_ROOT),
        });
        config.http_gateway.enabled = true;
        config.http.enabled = false;
        config.http_gateway.listen = self.recorder_listen;
        config.http_gateway.matched_upstream = self.source_origin.clone();
        if let Some(seconds) = self.request_timeout_seconds {
            config.http_gateway.request_timeout_ms = seconds
                .checked_mul(1000)
                .context("request timeout too large")?;
        }
        config.http_gateway.fallback_mode = HttpGatewayFallbackMode::FixedResponse;
        config.http_gateway.fixed_response = Some(HttpGatewayFixedResponseConfig {
            status: 404,
            body: "recorder unavailable".to_owned(),
            ..Default::default()
        });
        config.http_gateway.ready.enabled = true;
        if let Some(path) = &self.ready_path {
            config.http_gateway.ready.path = path.clone();
        }
        config.recording.session_events = self.session_events;
        if config.recording.session_events {
            config.clear_case_capture_settings();
        } else if let Some(limit) = self.case_limit {
            config.http_gateway.per_api_case_limits.default = limit.get();
        }
        let recorder_data = self.data_root.join(crate::repository::LOCAL_DATA_ROOT);
        config.tls.ca_cert_path = recorder_data.join("traffic-recorder-ca.pem");
        config.tls.ca_key_path = recorder_data.join("traffic-recorder-ca-key.pem");
        if self.no_interception {
            config.dns_mock.enabled = false;
            config.tcp_gateway.enabled = false;
            config.udp_gateway.enabled = false;
            config.http_response_rewrite.enabled = false;
        } else {
            ensure!(
                config.dns_mock.enabled && config.tcp_gateway.enabled,
                "online interception requires enabled DNS and TCP gateways"
            );
        }
        if let Some(upstream) = self.dns_upstream {
            config.dns_mock.upstream_dns = upstream;
        }
        config.dns_mock.registry_path = self
            .data_root
            .join(crate::repository::LOCAL_ARTIFACTS_ROOT)
            .join("fake_dns_registry.json");
        config
            .validate()
            .context("invalid recording service configuration")?;
        Ok(config)
    }
}

fn parse_run_id(value: &str) -> std::result::Result<String, String> {
    if value.len() == 14
        && value.bytes().all(|c| c.is_ascii_digit())
        && chrono::NaiveDateTime::parse_from_str(value, "%Y%m%d%H%M%S").is_ok()
    {
        Ok(value.to_owned())
    } else {
        Err("run ID must be a valid 14-digit UTC timestamp".to_owned())
    }
}

fn system_dns() -> SocketAddr {
    std::fs::read_to_string("/etc/resolv.conf")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                line.strip_prefix("nameserver ")
                    .and_then(|ip| ip.trim().parse::<std::net::IpAddr>().ok())
            })
        })
        .map(|ip| SocketAddr::new(ip, 53))
        .unwrap_or_else(|| "8.8.8.8:53".parse().unwrap())
}

impl std::fmt::Debug for RecordOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecordOptions")
            .field("coordination", &self.coordination)
            .field("listen", &self.listen)
            .field("run_id", &self.run_id)
            .field("session_events", &self.session_events)
            .field("data_root", &self.data_root)
            .finish_non_exhaustive()
    }
}
