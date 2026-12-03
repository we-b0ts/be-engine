//! Select exact HTTP query parameters by dependency endpoint and route.
use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use hyper::{Method, Uri, http::uri::Authority};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use traffic_protocol::connection::Endpoint;
use traffic_protocol_http::{
    path_pattern::{matches_path_pattern, validate_path_selector},
    recorded::RecordedExchange,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpQueryPolicy {
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub exact_query: BTreeSet<String>,
}

impl HttpQueryPolicy {
    pub(super) fn validate(&self) -> Result<()> {
        let authority = self.host.parse::<Authority>().ok();
        ensure!(
            self.host.len() <= 255
                && !self.host.contains('*')
                && authority
                    .is_some_and(|value| { value.host() == self.host && value.port().is_none() })
                && self.port != 0,
            "reviewed HTTP query requires a literal host and nonzero port"
        );
        ensure!(
            self.method.len() <= 32
                && Method::from_bytes(self.method.as_bytes()).is_ok()
                && self.method == self.method.to_ascii_uppercase(),
            "invalid reviewed HTTP method"
        );
        ensure!(self.path.len() <= 1024, "reviewed HTTP path is too long");
        validate_path_selector(&self.path)?;
        ensure!(
            (1..=64).contains(&self.exact_query.len())
                && self.exact_query.iter().all(|name| {
                    !name.is_empty()
                        && name.len() <= 128
                        && name
                            .bytes()
                            .all(|byte| byte.is_ascii_graphic() && !b"&=#?".contains(&byte))
                }),
            "reviewed HTTP query requires 1..64 literal parameter names"
        );
        Ok(())
    }

    pub fn matches(&self, endpoint: &Endpoint, method: &str, uri: &str) -> bool {
        endpoint.port == self.port
            && endpoint.host == traffic_protocol::observation::normalize_host(&self.host)
            && method == self.method
            && uri
                .parse::<Uri>()
                .is_ok_and(|uri| matches_path_pattern(&self.path, uri.path()))
    }

    pub(super) fn validate_example(&self, recorded: &Value) -> Result<()> {
        ensure!(
            recorded["event_type"] == "http_exchange",
            "reviewed HTTP query policy requires a recorded HTTP dependency"
        );
        let recorded: RecordedExchange = serde_json::from_value(recorded.clone())?;
        let (_, endpoint) = recorded.identity()?;
        ensure!(
            self.matches(&endpoint, &recorded.method, &recorded.uri),
            "reviewed HTTP query policy does not select the recorded example"
        );
        let uri = recorded.uri.parse::<Uri>().context("recorded HTTP URI")?;
        let names: BTreeSet<_> = uri
            .query()
            .into_iter()
            .flat_map(|query| query.split('&'))
            .filter_map(|part| part.split_once('=').map(|(name, _)| name))
            .collect();
        ensure!(
            self.exact_query
                .iter()
                .all(|name| names.contains(name.as_str())),
            "reviewed HTTP query parameter is absent from the recorded example"
        );
        Ok(())
    }
}
