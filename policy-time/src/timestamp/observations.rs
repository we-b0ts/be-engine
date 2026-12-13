//! Timestamp-owned relationship state is transactional through the host observation port.
use std::{any::Any, collections::BTreeMap};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use traffic_policy::{ObservationState, ObservationUpdate, ScopeKey};

const MAX_OBSERVATIONS: usize = 4096;
type Group = (String, Option<String>, ScopeKey);
type Pair = (i128, i128);

#[derive(Clone, Default)]
pub(super) struct TimestampObservations {
    groups: BTreeMap<Group, Vec<Pair>>,
    scoped_count: usize,
}

impl TimestampObservations {
    pub(super) fn one(clock: String, group: Option<String>, scope: ScopeKey, pair: Pair) -> Self {
        let scoped_count = usize::from(!scope.is_shared());
        Self {
            groups: BTreeMap::from([((clock, group, scope), vec![pair])]),
            scoped_count,
        }
    }

    fn additions(&self, other: &dyn ObservationState) -> Result<Vec<(Group, Pair)>> {
        let other = other
            .as_any()
            .downcast_ref::<Self>()
            .context("timestamp observation implementation changed")?;
        let mut additions = Vec::with_capacity(other.groups.len());
        let mut scoped_count = self.scoped_count;
        for (group, pairs) in &other.groups {
            let existing = self
                .groups
                .get(group)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let mut shared_count = existing.len();
            let count = if group.2.is_shared() {
                &mut shared_count
            } else {
                &mut scoped_count
            };
            // Each incoming group already contains distinct, mutually validated
            // pairs. Only relationships across the two states are new.
            for &pair in pairs {
                if existing.contains(&pair) {
                    continue;
                }
                ensure!(
                    *count < MAX_OBSERVATIONS,
                    "time relationship exceeds 4096 distinct observations"
                );
                for &previous in existing {
                    traffic_time::validate_relationships(&[previous, pair])?;
                }
                *count += 1;
                additions.push((group.clone(), pair));
            }
        }
        Ok(additions)
    }

    fn insert_validated(&mut self, additions: Vec<(Group, Pair)>) {
        for (group, pair) in additions {
            self.scoped_count += usize::from(!group.2.is_shared());
            self.groups.entry(group).or_default().push(pair);
        }
    }
}

pub(super) fn is_implicit(group: Option<&str>) -> bool {
    group.is_some_and(|group| {
        traffic_time::declaration::is_schema_clock_group(
            group.split(".occurrence.").next().unwrap_or(group),
        )
    })
}

impl ObservationState for TimestampObservations {
    fn clone_state(&self) -> Box<dyn ObservationState> {
        Box::new(self.clone())
    }

    fn merge(&mut self, other: &dyn ObservationState) -> Result<()> {
        self.insert_validated(self.additions(other)?);
        Ok(())
    }

    fn prepare_update(&self, other: &dyn ObservationState) -> Result<Option<ObservationUpdate>> {
        let additions = self.additions(other)?;
        Ok(Some(Box::new(move |state| {
            let state = (state as &mut dyn Any)
                .downcast_mut::<Self>()
                .expect("prepared timestamp observation state");
            state.insert_validated(additions);
        })))
    }

    fn scope(&mut self, context: &str) {
        let digest = Sha256::digest(context.as_bytes());
        self.groups = std::mem::take(&mut self.groups)
            .into_iter()
            .map(|((clock, group, scope), pairs)| {
                let group = group.map(|group| {
                    if is_implicit(Some(&group)) {
                        format!("{group}.occurrence.{digest:x}")
                    } else {
                        group
                    }
                });
                ((clock, group, scope), pairs)
            })
            .collect();
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests;
