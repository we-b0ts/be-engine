//! Timestamp-owned relationship state is transactional through the host observation port.
use std::{any::Any, collections::BTreeMap};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use traffic_policy::{ObservationState, ObservationUpdate, ScopeKey};

const MAX_OBSERVATIONS: usize = 4096;
type Group = (String, Option<String>, ScopeKey);

#[derive(Clone, Default)]
pub(super) struct TimestampObservations {
    groups: BTreeMap<Group, Vec<(i128, i128)>>,
    scoped_count: usize,
}

impl TimestampObservations {
    pub(super) fn one(
        clock: String,
        group: Option<String>,
        scope: ScopeKey,
        pair: (i128, i128),
    ) -> Self {
        let scoped_count = usize::from(!scope.is_shared());
        Self {
            groups: BTreeMap::from([((clock, group, scope), vec![pair])]),
            scoped_count,
        }
    }

    fn validate_insert(&self, group: &Group, pair: (i128, i128)) -> Result<bool> {
        let existing = self.groups.get(group);
        if existing.is_some_and(|pairs| pairs.contains(&pair)) {
            return Ok(false);
        }
        let count = if group.2.is_shared() {
            existing.map_or(0, Vec::len)
        } else {
            self.scoped_count
        };
        ensure!(
            count < MAX_OBSERVATIONS,
            "time relationship exceeds 4096 distinct observations"
        );
        for other in existing.into_iter().flatten() {
            traffic_time::validate_relationships(&[*other, pair])?;
        }
        Ok(true)
    }

    fn insert_validated(&mut self, group: Group, pair: (i128, i128)) {
        self.scoped_count += usize::from(!group.2.is_shared());
        self.groups.entry(group).or_default().push(pair);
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
        let other = other
            .as_any()
            .downcast_ref::<Self>()
            .context("timestamp observation implementation changed")?;
        for (group, pairs) in &other.groups {
            for pair in pairs {
                if self.validate_insert(group, *pair)? {
                    self.insert_validated(group.clone(), *pair);
                }
            }
        }
        Ok(())
    }

    fn prepare_update(&self, other: &dyn ObservationState) -> Result<Option<ObservationUpdate>> {
        let other = other
            .as_any()
            .downcast_ref::<Self>()
            .context("timestamp observation implementation changed")?;
        let mut groups = other.groups.iter();
        let Some((group, pairs)) = groups.next() else {
            return Ok(None);
        };
        let [pair] = pairs.as_slice() else {
            return Ok(None);
        };
        if groups.next().is_some() {
            return Ok(None);
        }
        let pair = *pair;
        if !self.validate_insert(group, pair)? {
            return Ok(Some(Box::new(|_| {})));
        }
        let group = group.clone();
        Ok(Some(Box::new(move |state| {
            let state = (state as &mut dyn Any)
                .downcast_mut::<Self>()
                .expect("prepared timestamp observation state");
            state.insert_validated(group, pair);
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
