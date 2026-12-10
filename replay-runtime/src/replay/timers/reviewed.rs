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
    #[serde(default)]
    source_clock_only: bool,
    #[serde(default)]
    case_clock: bool,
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
                valid_name(site)
                    && (rule.offset_ms != 0
                        || rule.not_before.is_some()
                        || rule.source_clock_only
                        || rule.case_clock),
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
    pub(super) fn uses_case_clock(&self, site: &str) -> bool {
        self.plan
            .reviewed_policy
            .as_ref()
            .and_then(|policy| policy.sites.get(site))
            .is_some_and(|rule| rule.case_clock)
    }

    pub(super) fn has_reviewed_delay(&self, site: &str) -> bool {
        self.plan
            .reviewed_policy
            .as_ref()
            .and_then(|policy| policy.sites.get(site))
            .is_some_and(|rule| rule.offset_ms != 0 || rule.not_before.is_some())
    }

    pub(super) fn allows_stall_wake(&self, site: &str) -> bool {
        self.plan
            .reviewed_policy
            .as_ref()
            .and_then(|policy| policy.sites.get(site))
            .is_none_or(|rule| rule.not_before.is_none() && !rule.source_clock_only)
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
        let boundary = policy.primary_completions.get(&stream).with_context(|| {
            format!(
                "timer site {:?} stream {stream} has no Source primary completion or request open at Stop",
                registration.site
            )
        })?;
        // Multiple events can share a microsecond. A strictly later Source time
        // lets completion commit before the wake, or Stop release an open wait.
        let after = boundary
            .checked_add(1)
            .context("primary timer boundary exceeds the Source clock")?;
        Ok(adjusted.max(after.saturating_sub(registered_at)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reviewed_cache_expiry_uses_only_the_source_clock_for_every_stream() -> Result<()> {
        let policy: ReviewedPolicy = serde_json::from_value(json!({
            "version": 1,
            "sites": {
                "cache.expiry": {"source_clock_only": true},
                "poll.retry": {"offset_ms": 5}
            }
        }))?;
        policy.validate()?;
        let mut timers = Timers::default();
        timers.plan.reviewed_policy = Some(policy);

        assert!(!timers.allows_stall_wake("cache.expiry"));
        assert!(!timers.has_reviewed_delay("cache.expiry"));
        assert!(timers.allows_stall_wake("poll.retry"));
        assert!(timers.allows_stall_wake("other"));
        let request = serde_json::from_value(json!({
            "version": 1, "case_id": "session", "site": "cache.expiry", "stream": "page-key",
            "occurrence": 1, "consumed_through": 0, "delay_micros": 30000000
        }))?;
        assert_eq!(
            timers.reviewed_delay(&request, 30_000_000, 100)?,
            30_000_000
        );
        Ok(())
    }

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
        request.stream = "42".into();
        let error = timers.reviewed_delay(&request, 10_000, 2_000).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("stream 42 has no Source primary")
        );
        request.stream = "unknown".into();
        assert!(timers.reviewed_delay(&request, 10_000, 2_000).is_err());
        request.site = "unreviewed".into();
        assert_eq!(timers.reviewed_delay(&request, 10_000, 2_000)?, 10_000);
        Ok(())
    }

    #[tokio::test]
    async fn a_reviewed_request_open_at_stop_is_released_without_a_wake() -> Result<()> {
        use traffic_replay::{EventKind, SequenceRuntime, SourceEvent, StreamEvent};

        let mut policy: ReviewedPolicy = serde_json::from_value(json!({
            "version":1, "sites":{"expiry":{"not_before":"primary_completion"}}
        }))?;
        policy.primary_completions.insert(12, 5_000);
        let mut timers = Timers::default();
        timers.plan.reviewed_policy = Some(policy);
        let request: Registration = serde_json::from_value(json!({
            "version":1, "case_id":"session", "site":"expiry", "stream":"12",
            "occurrence":1, "consumed_through":0, "delay_micros":1
        }))?;
        let runtime = SequenceRuntime::streaming_session(Some(std::time::Duration::ZERO), []);
        let event = |sequence, offset_micros, kind| StreamEvent {
            source: SourceEvent {
                sequence,
                offset_micros,
                dependency_sequence: 0,
                kind,
            },
            receipt_start: None,
        };
        runtime.push_stream(
            vec![
                event(12, 100, EventKind::PrimaryRequest),
                event(17, 5_000, EventKind::SessionStop),
                event(19, 5_000, EventKind::SessionSourceExit),
            ],
            true,
        )?;
        runtime.commit_driver(12)?;
        let mut timer = runtime
            .register_source_timer(timers.allows_stall_wake("expiry"), None, |offset| {
                timers.reviewed_delay(&request, 1, offset)
            })?
            .context("expected a registered timer")?;
        assert!(!runtime.source_timer_due(17));
        runtime.commit_driver(17)?;
        assert!(timer.reached().await.is_none());
        runtime.commit_driver(19)?;
        assert!(runtime.complete());
        Ok(())
    }
}
