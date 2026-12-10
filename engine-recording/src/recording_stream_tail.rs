//! Request-start selectors freeze whole-task capture ownership before forwarding.

use anyhow::{Context, Result, ensure};
use hyper::{HeaderMap, Method, Uri};
use traffic_model::observation::{RequestObservation, RequestScope};

use crate::AppState;
use crate::active_case::DependencyTargets;
use crate::config::BackgroundDependencyRuleConfig;
use crate::protocols::recording::request::DependencyRequest;

#[cfg(test)]
mod tests;

impl AppState {
    pub(crate) fn admit_http_dependency(
        &self,
        method: &Method,
        uri: &Uri,
        authority: Option<&str>,
        headers: &mut HeaderMap,
    ) -> Result<DependencyTargets> {
        if !self.session_events() {
            headers.remove(traffic_protocol_http::observation::REQUEST_META_HEADER);
            return Ok(self.capture_http_dependency_request(method, uri, authority, None));
        }
        let observation =
            traffic_protocol_http::observation::take_header(headers).and_then(|observation| {
                let observation = observation.context("request is missing Case ID metadata")?;
                if let RequestScope::Case { case_id } = observation.scope {
                    ensure!(
                        self.inner.session_ingress.has_admitted_case(case_id),
                        "request carries an unknown Source Case ID {case_id}"
                    );
                }
                Ok(observation)
            });
        match observation {
            Ok(observation) => {
                Ok(self.capture_http_dependency_request(method, uri, authority, Some(observation)))
            }
            Err(error) => {
                let rejected = self
                    .inner
                    .active_cases
                    .current_targets_for_http_request(false);
                let seq = rejected.capture.as_ref().map_or_else(
                    || "unknown".into(),
                    |capture| capture.dependency_id().to_string(),
                );
                let failure = format!(
                    "Source seq {seq}: HTTP dependency {method} {}: {error:#}",
                    uri.path()
                );
                tracing::error!(%failure, "recording rejected an HTTP dependency");
                self.fail_session_recording(&failure);
                Err(anyhow::anyhow!(failure))
            }
        }
    }

    pub fn capture_http_dependency_request(
        &self,
        method: &Method,
        uri: &Uri,
        authority: Option<&str>,
        observation: Option<RequestObservation>,
    ) -> DependencyTargets {
        if let Some(observation) = observation
            && matches!(observation.scope, RequestScope::Case { .. })
        {
            return self
                .inner
                .active_cases
                .targets_for_observed_http_request(observation, true);
        }
        let process_owned = self
            .config()
            .process_owned_dependencies
            .iter()
            .filter(|rule| rule.matches_http_request(method.as_str(), uri, authority))
            .map(|rule| rule.name().to_owned())
            .collect::<Vec<_>>();
        let definite = crate::recorder::process_classification::definite_process(
            &process_owned,
            &self.config().process_dependency_tasks,
        );
        let registry = &self.inner.active_cases;
        let targets = match observation {
            Some(observation) => registry.targets_for_observed_http_request(observation, false),
            None => registry.current_targets_for_http_request(!definite),
        };
        crate::recorder::process_classification::classify(
            targets,
            process_owned,
            &self.config().process_dependency_tasks,
        )
    }

    #[allow(dead_code)]
    pub fn capture_typed_dependency_request(
        &self,
        request: DependencyRequest<'_>,
    ) -> DependencyTargets {
        let process_owned = self.stream_tail_process_rules(&request);
        let metadata_only = match &request {
            DependencyRequest::Mysql { command, .. } => {
                crate::mysql::wire::is_no_response_command(command)
            }
            DependencyRequest::Redis { command, args, .. } => {
                crate::redis::is_client_library_info(command, args)
            }
        };
        let targets = self.process_observation_targets(&process_owned, !metadata_only);
        crate::recorder::process_classification::classify(
            targets,
            process_owned,
            &self.config().process_dependency_tasks,
        )
    }

    #[allow(dead_code)]
    fn process_observation_targets(&self, rules: &[String], business: bool) -> DependencyTargets {
        let definite = crate::recorder::process_classification::definite_process(
            rules,
            &self.config().process_dependency_tasks,
        );
        self.inner
            .active_cases
            .current_targets_for_request_with_tail(business && !definite)
    }

    #[allow(dead_code)]
    fn stream_tail_process_rules(&self, request: &DependencyRequest<'_>) -> Vec<String> {
        self.config()
            .process_owned_dependencies
            .iter()
            .filter(|rule| {
                if rule.trigger_source().is_some() {
                    return false;
                }
                match (rule, request) {
                    (
                        rule,
                        DependencyRequest::Redis {
                            target_port,
                            command,
                            args,
                        },
                    ) => crate::config::process_owned_dependencies::redis_rule_matches(
                        rule,
                        *target_port,
                        command,
                        args,
                    ),
                    (
                        BackgroundDependencyRuleConfig::Mysql { selector, .. },
                        DependencyRequest::Mysql {
                            target_host,
                            target_port,
                            database,
                            username,
                            command,
                            sql,
                            ..
                        },
                    ) => selector.matches_query(
                        *target_host,
                        *target_port,
                        *database,
                        *username,
                        command,
                        *sql,
                    ),
                    _ => false,
                }
            })
            .map(|rule| rule.name().to_owned())
            .collect()
    }
}
