//! Physical lane predecessors are independent of command candidate buckets.
use std::collections::HashMap;
use uuid::Uuid;

use crate::ReplaySource;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LaneOwner {
    Case,
    Startup,
    Process,
    Unattributed,
}

impl LaneOwner {
    pub fn new(source: ReplaySource) -> Self {
        match source {
            ReplaySource::Case => Self::Case,
            ReplaySource::Startup => Self::Startup,
            ReplaySource::Process => Self::Process,
            ReplaySource::Unattributed => Self::Unattributed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LaneKey {
    pub owner: LaneOwner,
    pub case: Option<String>,
    pub connection: Uuid,
}

#[derive(Debug, Default)]
struct Lane {
    slots: Vec<(usize, Option<u64>)>,
    out_of_order: bool,
}

#[derive(Debug, Default)]
pub struct LaneIndex {
    lanes: HashMap<LaneKey, Lane>,
    references: HashMap<usize, (LaneKey, Option<u64>)>,
}

impl LaneIndex {
    pub fn register(&mut self, key: LaneKey, sequence: u64, index: usize) {
        self.register_optional(key, Some(sequence), index);
    }

    pub fn register_optional(&mut self, key: LaneKey, sequence: Option<u64>, index: usize) {
        let lane = self.lanes.entry(key.clone()).or_default();
        lane.out_of_order |= lane.slots.last().is_some_and(|&(_, last)| last > sequence);
        lane.slots.push((index, sequence));
        self.references.insert(index, (key, sequence));
    }

    /// Notify the caller of one removed member per lane that became empty.
    pub(crate) fn discard(&mut self, retired: super::Retired<'_>, mut empty: impl FnMut(usize)) {
        for index in retired.0 {
            self.references.remove(index);
        }
        self.lanes.retain(|_, lane| {
            let entries = &mut lane.slots;
            let first = entries[0].0;
            entries.retain(|&(index, _)| !retired.contains(index));
            if entries.is_empty() {
                empty(first);
            }
            !entries.is_empty()
        });
    }

    pub fn blocker(
        &self,
        candidate: usize,
        mut prevents_progress: impl FnMut(usize) -> bool,
    ) -> Option<usize> {
        let (key, sequence) = self.references.get(&candidate)?;
        let lane = self.lanes.get(key)?;
        // Session admissions are monotone. A late registration in a frozen
        // inventory can still have an earlier (or missing) sequence.
        for &(index, prior) in &lane.slots {
            if prior < *sequence {
                if prevents_progress(index) {
                    return Some(index);
                }
            } else if !lane.out_of_order {
                break;
            }
        }
        None
    }

    /// Build a blocker-existence lookup for one selection with stable status.
    /// Only the lowest blocking sequence matters when no blocker identity is
    /// needed. Keep this cache local to the selection because status is live.
    pub fn blocked_candidates(
        &self,
        mut prevents_progress: impl FnMut(usize) -> bool,
    ) -> impl FnMut(usize) -> bool {
        let mut first_blocking = HashMap::new();
        move |candidate| {
            let Some((key, sequence)) = self.references.get(&candidate) else {
                return false;
            };
            first_blocking
                .entry(key)
                .or_insert_with(|| {
                    self.lanes
                        .get(key)
                        .into_iter()
                        .flat_map(|lane| &lane.slots)
                        .filter(|(index, _)| prevents_progress(*index))
                        .map(|(_, sequence)| *sequence)
                        .min()
                })
                .is_some_and(|first| first < *sequence)
        }
    }

    pub fn unique_slot(&self, key: &LaneKey, sequence: u64) -> Option<usize> {
        let mut slots = self
            .lanes
            .get(key)?
            .slots
            .iter()
            .filter(|(_, prior)| *prior == Some(sequence));
        let (index, _) = slots.next()?;
        slots.next().is_none().then_some(*index)
    }

    pub fn previous_slot(&self, index: usize) -> Option<usize> {
        let (key, Some(sequence)) = self.references.get(&index)? else {
            return None;
        };
        let previous = self
            .lanes
            .get(key)?
            .slots
            .iter()
            .filter_map(|(_, prior)| prior.filter(|prior| prior < sequence))
            .max()?;
        self.unique_slot(key, previous)
    }

    /// Effective lane members from `first` up to, but excluding, `candidate`.
    pub fn bounded_prefix(
        &self,
        first: usize,
        candidate: usize,
        limit: usize,
    ) -> Option<Vec<usize>> {
        let (first_key, Some(first_sequence)) = self.references.get(&first)? else {
            return None;
        };
        let (key, Some(sequence)) = self.references.get(&candidate)? else {
            return None;
        };
        if first_key != key || first_sequence >= sequence {
            return None;
        }
        let mut slots = Vec::new();
        for &(index, prior) in &self.lanes.get(key)?.slots {
            if let Some(prior) = prior.filter(|prior| (*first_sequence..*sequence).contains(prior))
            {
                if slots.len() == limit {
                    return None;
                }
                slots.push((prior, index));
            }
        }
        slots.sort_unstable();
        if slots.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return None;
        }
        Some(slots.into_iter().map(|(_, index)| index).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn predecessor_lookup_matches_a_full_scan_for_sorted_sparse_and_out_of_order_slots() {
        let lane = LaneKey {
            owner: LaneOwner::Startup,
            case: None,
            connection: Uuid::nil(),
        };
        for sequences in [
            [None, Some(2), Some(2), Some(7), Some(9)],
            [Some(7), Some(2), Some(2), None, Some(9)],
            [Some(2), Some(2), Some(9), Some(9), Some(1)],
        ] {
            let mut index = LaneIndex::default();
            for (position, seq) in sequences.into_iter().enumerate() {
                index.register_optional(lane.clone(), seq, position);
            }
            for mask in 0..(1 << sequences.len()) {
                let blocks = |position: usize| mask & (1 << position) != 0;
                for (current, sequence) in sequences.into_iter().enumerate() {
                    let expected = sequences.iter().enumerate().find_map(|(position, prior)| {
                        (*prior < sequence && blocks(position)).then_some(position)
                    });
                    assert_eq!(index.blocker(current, blocks), expected);
                }
            }
        }
    }
}
