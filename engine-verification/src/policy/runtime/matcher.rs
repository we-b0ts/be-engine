//! Application policy lifecycle and accounting over the shared value-service port.
use super::config::{LoadedReplayPolicy, load_replay_policy};
use super::report::ReplayPolicyReport;
use crate::replay::ReplayCase;
use anyhow::{Result, ensure};
use std::{collections::BTreeMap, path::Path};

#[derive(Debug)]
pub struct ReplayPolicyRuntime {
    pub request_contracts: super::request_contract::RequestContracts,
    loaded: LoadedReplayPolicy,
}

impl ReplayPolicyRuntime {
    pub fn fingerprint(&self) -> &str {
        &self.loaded.fingerprint
    }

    #[allow(dead_code)]
    #[cfg(test)]
    pub fn load(path: &Path, cases: &BTreeMap<String, ReplayCase>) -> Result<Self> {
        Self::load_with_sources(path, cases, true)
    }

    pub fn load_with_sources(
        path: &Path,
        cases: &BTreeMap<String, ReplayCase>,
        observe_sources: bool,
    ) -> Result<Self> {
        let mut loaded = load_replay_policy(path)?;
        loaded.enable_positional_identities();
        for case in cases.values() {
            ensure!(
                case.dir.join("expected-response.json").is_file()
                    || case.dir.join("expected_response.json").is_file(),
                "replay policy requires an expected response under {}",
                case.dir.display()
            );
        }
        ensure!(
            loaded.document.dependency_rules.is_empty()
                && loaded.document.dynamic_values.is_empty(),
            "legacy dependency policies require an installed native state capability"
        );
        let mut request_contracts =
            super::request_contract::RequestContracts::load(&[], path, cases)?;
        request_contracts.configure_compiled(loaded.compiled.clone())?;
        if let Ok(root) = crate::config::resolve_unified_policy_root(path) {
            let reviewed = traffic_engine_config::config::reviewed_requests::load(&root)?;
            if !reviewed.is_empty() {
                loaded.fingerprint = crate::policy_evidence::digest(&serde_json::to_vec(&(
                    "replay-with-reviewed-request-matching/v1",
                    &loaded.fingerprint,
                    &reviewed,
                ))?);
                request_contracts.reviewed_requests = std::sync::Arc::new(reviewed);
            }
        }
        if observe_sources && request_contracts.enabled() {
            for case in cases.values() {
                let bytes = crate::dependency_index::scoped::read_bytes(&case.dependencies_path)?;
                request_contracts.observe_source(&case.id, &bytes, None)?;
            }
        }
        Ok(Self {
            request_contracts,
            loaded,
        })
    }

    pub fn begin_case(&mut self, case: &str) {
        self.request_contracts.begin_case(case);
    }

    pub fn report(&self) -> ReplayPolicyReport {
        let dependency_rules = self.request_contracts.reports();
        let unused_applicable_dependency_rule_ids = dependency_rules
            .iter()
            .filter(|rule| rule.applicable && rule.matches == 0)
            .map(|rule| rule.id.clone())
            .collect();
        ReplayPolicyReport {
            version: self.loaded.document.version,
            path: self.loaded.path.display().to_string(),
            fingerprint: self.loaded.fingerprint.clone(),
            expected_response: self.loaded.document.expected_response,
            dependency_rules,
            global_formats: self.request_contracts.global_format_reports(),
            dynamic_bindings: Vec::new(),
            key_bindings: Vec::new(),
            dynamic_capture_candidates: Vec::new(),
            request_contract_candidates: self.request_contracts.candidates(),
            unused_applicable_dependency_rule_ids,
            recorded_mysql_rule_applicability: BTreeMap::new(),
            recorded_redis_rule_applicability: BTreeMap::new(),
        }
    }
}
