//! Project-wide interpretation and recognition of standard time values.
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use traffic_contract::time::declaration::DEFAULT_EPOCH_WINDOW_DAYS;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TimePolicy {
    pub default_utc_offset: String,
    #[serde(skip_serializing_if = "default_epoch_window")]
    pub epoch_window_days: u32,
}

impl Default for TimePolicy {
    fn default() -> Self {
        Self {
            default_utc_offset: "+08:00".into(),
            epoch_window_days: DEFAULT_EPOCH_WINDOW_DAYS,
        }
    }
}

fn default_epoch_window(days: &u32) -> bool {
    *days == DEFAULT_EPOCH_WINDOW_DAYS
}

impl TimePolicy {
    pub fn offset(&self) -> Result<chrono::FixedOffset> {
        super::TimeContract {
            format: super::TimestampFormat::CalendarDate,
            relation: super::TimeRelation::PreserveOffset,
            anchor: super::TimeAnchor::Observation,
            utc_offset: Some(self.default_utc_offset.clone()),
            clock_group: None,
            clock_scope: Default::default(),
        }
        .offset()?
        .context("time.default_utc_offset is required")
    }
}
