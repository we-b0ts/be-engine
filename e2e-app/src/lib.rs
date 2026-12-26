//! Default application composition for traffic execution and rewrite coordination.
use std::collections::BTreeMap;

pub use traffic_engine::*;
// Only the application links both the managed coordinator and live recording
// gateways. Repository initialization uses the shared capture contracts.
pub use traffic_engine_recording::{
    AppState, Recorder, RecordingReadiness, RecordingWaitConfig, active_case, dns_mock, gateway,
    http, interaction, local_interception, network_probe, proxy, record_service, recorder,
    recording_case, recording_completion, recording_control, recording_dispatch, recording_network,
    recording_runtime, recording_stream_tail, recording_upstream, tcp_gateway, tcp_listener,
    udp_gateway, wait_for_recording_listeners, wait_for_recording_ready,
};
pub use traffic_replay_runtime::ReplayTimerConfig;
pub use traffic_replay_runtime::{direct_http_addresses, run_session_replay};
pub use traffic_rewrite::*;

pub fn initialize_application() {
    traffic_rewrite::initialize();
}

pub fn prepare_e2e_run(options: E2eRunPrepareOptions) -> anyhow::Result<E2eRunPrepareResult> {
    initialize_application();
    traffic_engine::prepare_e2e_run(options)
}

pub async fn run_e2e_api(context: E2eRunContext, api: &str) -> anyhow::Result<E2eApiRunResult> {
    initialize_application();
    traffic_engine::run_e2e_api(context, api).await
}

pub async fn run_e2e_round(context: E2eRunContext) -> anyhow::Result<E2eRunResult> {
    initialize_application();
    traffic_engine::run_e2e_round(context).await
}

pub async fn run_e2e_event_session(
    options: E2eEventSessionOptions,
) -> anyhow::Result<E2eEventSessionResult> {
    initialize_application();
    traffic_engine::run_e2e_event_session(options).await
}

pub async fn run_e2e_event_session_with_apis(
    options: E2eEventSessionOptions,
) -> anyhow::Result<(
    E2eEventSessionResult,
    BTreeMap<String, session::SessionApiCounts>,
)> {
    initialize_application();
    traffic_engine::run_e2e_event_session_with_apis(options).await
}

pub fn upgrade_source_snapshot(
    options: SourceUpgradeOptions,
) -> anyhow::Result<SourceUpgradeResult> {
    initialize_application();
    traffic_engine::upgrade_source_snapshot(options)
}

pub async fn run_replay(config: ReplayConfig) -> anyhow::Result<()> {
    initialize_application();
    traffic_replay_runtime::run_replay(config).await
}

pub async fn run_replay_with_lifecycle(
    config: ReplayConfig,
    lifecycle: ReplayLifecycleConfig,
) -> anyhow::Result<()> {
    initialize_application();
    traffic_replay_runtime::run_replay_with_lifecycle(config, lifecycle).await
}

pub async fn run_replay_with_counters(
    config: ReplayConfig,
    lifecycle: ReplayLifecycleConfig,
    counters: Option<ReplayEgressCounterReader>,
) -> anyhow::Result<()> {
    initialize_application();
    traffic_replay_runtime::run_replay_with_counters(config, lifecycle, counters).await
}

pub async fn run_replay_with_providers(
    config: ReplayConfig,
    lifecycle: ReplayLifecycleConfig,
    counters: Option<ReplayEgressCounterReader>,
    providers: std::sync::Arc<protocols::DependencyProviders>,
) -> anyhow::Result<()> {
    initialize_application();
    traffic_replay_runtime::run_replay_with_providers(config, lifecycle, counters, providers).await
}

pub async fn run_replay_with_timer_config(
    config: ReplayConfig,
    lifecycle: ReplayLifecycleConfig,
    counters: Option<ReplayEgressCounterReader>,
    timers: Option<ReplayTimerConfig>,
) -> anyhow::Result<()> {
    initialize_application();
    traffic_replay_runtime::run_replay_with_timer_config(config, lifecycle, counters, timers).await
}

pub async fn run_mysql_replay(config: MysqlReplayConfig) -> anyhow::Result<()> {
    run_replay(config).await
}
