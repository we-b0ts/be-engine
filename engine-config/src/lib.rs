//! Recorder settings and pure Source acquisition policy projection.
pub use traffic_engine_environment::{
    internal_runtime, repository, runtime_output, source_snapshot, startup,
};
pub use traffic_engine_policy::policy;
pub mod access_policy;
pub mod breeze;
pub mod config;
pub mod dns_mock;
mod interaction;
pub mod json_value;
pub mod mysql;
pub mod path_pattern;
pub mod protocol_contract;
mod protocols;
pub mod recording_api;
pub mod redis;
pub mod value_limits;
pub use config::*;
pub fn fingerprint(bytes: &[u8]) -> String {
    project::identity::fingerprint(bytes)
}
pub mod dependency;
mod recorder;
pub mod replay;
pub use mysql::operation::MysqlWriteOperation;
pub use traffic_model::DependencyExchangeOutcome;
pub mod http;
pub mod project;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
