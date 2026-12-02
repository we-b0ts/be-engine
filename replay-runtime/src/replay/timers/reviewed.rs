//! Recording-independent corrections for timer sites reviewed by a Target.
use std::{collections::BTreeMap, path::Path};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

use super::{Registration, Timers, plan::valid_name};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReviewedPolicy {
    version: u8,
    sites: BTreeMap<String, Correction>,
    #[serde(skip)]
    primary_completions: BTreeMap<u64, u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Correction {
    #[serde(default)]
    offset_ms: i64,
    not_before: Option<Boundary>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Boundary {
    PrimaryCompletion,
}

impl ReviewedPolicy {
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            self.version == 1,
            "unsupported timer policy version {}",
            self.version
        );
        for (site, rule) in &self.sites {
            ensure!(
                valid_name(site) && (rule.offset_ms != 0 || rule.not_before.is_some()),
                "invalid timer correction for site {site:?}"
            );
            ensure!(
                rule.offset_ms.checked_mul(1000).is_some(),
                "timer offset overflows for site {site:?}"
            );
        }
        Ok(())
    }
}

impl Timers {
    pub(super) fn allows_stall_wake(&self, site: &str) -> bool {
        self.plan
            .reviewed_policy
            .as_ref()
            .and_then(|policy| policy.sites.get(site))
            .is_none_or(|rule| rule.not_before.is_none())
    }

    pub(in crate::replay) async fn prepare_reviewed(
        &mut self,
        root: &Path,
        session: bool,
    ) -> Result<()> {
        let Some(policy) = &mut self.plan.reviewed_policy else {
            return Ok(());
        };
        ensure!(session, "reviewed timer policies require Session Replay");
        if policy.sites.values().any(|rule| rule.not_before.is_some()) {
            let root = root.to_owned();
            policy.primary_completions = tokio::task::spawn_blocking(move || {
                traffic_recording_store::session::primary_completion_offsets(&root)
            })
            .await
            .context("read Source primary timer boundaries")??;
        }
        Ok(())
    }

    pub(super) fn reviewed_delay(
        &self,
        registration: &Registration,
        delay: u64,
        registered_at: u64,
    ) -> Result<u64> {
        let Some(policy) = &self.plan.reviewed_policy else {
            return Ok(delay);
        };
        let Some(rule) = policy.sites.get(&registration.site) else {
            return Ok(delay);
        };
        let adjusted = delay.saturating_add_signed(rule.offset_ms * 1000);
        if rule.not_before.is_none() {
            return Ok(adjusted);
        }
        let stream: u64 = registration.stream.parse().with_context(|| {
            format!(
                "timer site {:?} requires a Source request sequence as its stream",
                registration.site
            )
        })?;
        let completed = policy.primary_completions.get(&stream).with_context(|| {
            format!("missing primary completion for reviewed timer stream {stream}")
        })?;
        // Multiple events can share a microsecond. A strictly later Source time
        // ensures the completion itself has been delivered before this wake.
        Ok(adjusted.max(completed.saturating_add(1).saturating_sub(registered_at)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_reviewed_boundary_uses_each_streams_recorded_completion() -> Result<()> {
        let mut policy: ReviewedPolicy = serde_json::from_value(json!({
            "version":1, "sites":{"expiry":{"offset_ms":-2,"not_before":"primary_completion"}}
        }))?;
        policy.validate()?;
        policy.primary_completions = BTreeMap::from([(17, 9_000), (41, 13_000)]);
        let mut timers = Timers::default();
        timers.plan.reviewed_policy = Some(policy);
        let mut request: Registration = serde_json::from_value(json!({
            "version":2, "case_id":"session", "site":"expiry", "stream":"17",
            "occurrence":1, "consumed_through":0, "delay_micros":10_000
        }))?;
        assert_eq!(timers.reviewed_delay(&request, 10_000, 2_000)?, 8_000);
        request.stream = "41".into();
        assert_eq!(timers.reviewed_delay(&request, 10_000, 2_000)?, 11_001);
        request.stream = "unknown".into();
        assert!(timers.reviewed_delay(&request, 10_000, 2_000).is_err());
        request.site = "unreviewed".into();
        assert_eq!(timers.reviewed_delay(&request, 10_000, 2_000)?, 10_000);
        Ok(())
    }
}
