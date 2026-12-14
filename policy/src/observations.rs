//! Candidate-local observations are merged and scoped by their registered owner.
use anyhow::{Result, ensure};
use std::{any::Any, collections::BTreeMap};

use crate::PolicyDescriptor;

/// An update validated against the current state of one policy.
pub type ObservationUpdate = Box<dyn FnOnce(&mut dyn ObservationState) + Send + Sync>;

pub trait ObservationState: Any + Send + Sync {
    fn clone_state(&self) -> Box<dyn ObservationState>;
    fn merge(&mut self, other: &dyn ObservationState) -> Result<()>;
    /// Prepare an in-place update. Returning None uses a cloned state for validation.
    fn prepare_update(&self, _other: &dyn ObservationState) -> Result<Option<ObservationUpdate>> {
        Ok(None)
    }
    fn scope(&mut self, _context: &str) {}
    fn as_any(&self) -> &dyn Any;
}

#[derive(Default)]
pub struct Observations {
    states: BTreeMap<&'static str, (u32, Box<dyn ObservationState>)>,
}

/// A validated change to one policy's observation state.
#[must_use]
pub struct PreparedObservation {
    id: &'static str,
    version: u32,
    change: ObservationChange,
}

enum ObservationChange {
    Replace(Box<dyn ObservationState>),
    Update(ObservationUpdate),
}

impl Clone for Observations {
    fn clone(&self) -> Self {
        Self {
            states: self
                .states
                .iter()
                .map(|(&id, (version, state))| (id, (*version, state.clone_state())))
                .collect(),
        }
    }
}

impl std::fmt::Debug for Observations {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_map()
            .entries(self.states.iter().map(|(id, (version, _))| (id, version)))
            .finish()
    }
}

impl Observations {
    pub fn get<T: ObservationState>(&self, descriptor: &PolicyDescriptor) -> Option<&T> {
        let (version, state) = self.states.get(descriptor.id)?;
        (*version == descriptor.version)
            .then(|| state.as_any().downcast_ref())
            .flatten()
    }
    pub fn is_empty(&self) -> bool {
        self.states.is_empty()
    }

    pub fn observe(
        &mut self,
        descriptor: &PolicyDescriptor,
        incoming: Box<dyn ObservationState>,
    ) -> Result<()> {
        let prepared = self.prepare(descriptor, incoming)?;
        self.commit(prepared);
        Ok(())
    }

    /// Validate one update without cloning the other policies or mutating this set.
    pub fn prepare(
        &self,
        descriptor: &PolicyDescriptor,
        incoming: Box<dyn ObservationState>,
    ) -> Result<PreparedObservation> {
        self.prepare_policy(descriptor.id, descriptor.version, incoming)
    }

    fn prepare_policy(
        &self,
        id: &'static str,
        version: u32,
        incoming: Box<dyn ObservationState>,
    ) -> Result<PreparedObservation> {
        let change = match self.states.get(id) {
            Some((existing_version, existing)) => {
                ensure!(
                    *existing_version == version,
                    "policy observation versions differ"
                );
                if let Some(update) = existing.prepare_update(incoming.as_ref())? {
                    ObservationChange::Update(update)
                } else {
                    let mut staged = existing.clone_state();
                    staged.merge(incoming.as_ref())?;
                    ObservationChange::Replace(staged)
                }
            }
            None => ObservationChange::Replace(incoming),
        };
        Ok(PreparedObservation {
            id,
            version,
            change,
        })
    }

    /// Apply a prepared change to its original state or an unchanged snapshot of it.
    pub fn commit(&mut self, prepared: PreparedObservation) {
        match prepared.change {
            ObservationChange::Replace(state) => {
                self.states.insert(prepared.id, (prepared.version, state));
            }
            ObservationChange::Update(update) => {
                let (_, state) = self
                    .states
                    .get_mut(prepared.id)
                    .expect("prepared policy state");
                update(state.as_mut());
            }
        }
    }

    pub fn merge(&mut self, other: Self) -> Result<()> {
        if other.is_empty() {
            return Ok(());
        }
        if self.is_empty() {
            *self = other;
            return Ok(());
        }

        // Each policy occurs at most once. Validate all changes against the
        // original states so a later rejection cannot commit an earlier update.
        let changes = other
            .states
            .into_iter()
            .map(|(id, (version, state))| self.prepare_policy(id, version, state))
            .collect::<Result<Vec<_>>>()?;
        for change in changes {
            self.commit(change);
        }
        Ok(())
    }

    pub fn scope(&mut self, context: &str) {
        for (_, state) in self.states.values_mut() {
            state.scope(context);
        }
    }
}

#[cfg(test)]
mod tests;
