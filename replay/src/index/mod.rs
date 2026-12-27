//! Immutable candidate postings and independent physical lane constraints.
use std::sync::Arc;

use smallvec::{SmallVec, smallvec};

mod candidate;
mod lane;
pub use candidate::CandidateIndex;
mod postings;
pub use lane::{LaneIndex, LaneKey, LaneOwner};
pub use postings::Postings;

/// One sorted set of completed Source slots for the entire refill. A slot can
/// finish out of order, so a high-water mark alone cannot authorize eviction.
#[derive(Clone, Copy)]
pub(crate) struct Retired<'a>(&'a [usize]);

impl<'a> Retired<'a> {
    pub(crate) fn new(indices: &'a [usize]) -> Self {
        debug_assert!(indices.windows(2).all(|pair| pair[0] < pair[1]));
        Self(indices)
    }

    fn contains(self, index: usize) -> bool {
        let [first, ..] = self.0 else { return false };
        index >= *first && index <= self.0[self.0.len() - 1] && self.0.binary_search(&index).is_ok()
    }
}

/// Merge posting lists lazily by original inventory position, deduplicating
/// candidates found by more than one request shape.
#[derive(Debug, Clone)]
pub struct CandidateCursor {
    // A primary and an alternate shape can each contribute a strict and a
    // relaxed lookup without allocating storage for the merge.
    postings: SmallVec<[PostingCursor; 4]>,
}

#[derive(Debug, Clone)]
struct PostingCursor {
    indices: Arc<[usize]>,
    position: usize,
}

impl PostingCursor {
    fn peek(&self) -> Option<usize> {
        self.indices.get(self.position).copied()
    }
}

impl CandidateCursor {
    pub fn only(index: Option<usize>) -> Self {
        Self::new(index.into_iter().collect::<Vec<_>>().into())
    }
    pub fn new(indices: Arc<[usize]>) -> Self {
        Self {
            postings: smallvec![PostingCursor {
                indices,
                position: 0,
            }],
        }
    }

    pub fn merge(mut self, other: Self) -> Self {
        self.postings.extend(other.postings);
        self
    }

    pub(crate) fn after(mut self, index: usize) -> Self {
        for posting in &mut self.postings {
            posting.position += posting.indices[posting.position..]
                .partition_point(|&candidate| candidate <= index);
        }
        self
    }

    pub fn into_indices(mut self) -> Arc<[usize]> {
        if self.postings.len() == 1 && self.postings[0].position == 0 {
            return self.postings.pop().expect("single posting list").indices;
        }
        self.collect::<Vec<_>>().into()
    }
}

impl Iterator for CandidateCursor {
    type Item = usize;

    fn next(&mut self) -> Option<Self::Item> {
        if let [posting] = self.postings.as_mut_slice() {
            let selected = posting.peek()?;
            posting.position += 1;
            return Some(selected);
        }
        let selected = self.postings.iter().filter_map(PostingCursor::peek).min()?;
        for posting in &mut self.postings {
            posting.position += usize::from(posting.peek() == Some(selected));
        }
        Some(selected)
    }
}

mod membership;
pub use membership::CaseMembership;
mod scope;
pub use scope::ScopePartition;

#[cfg(test)]
mod tests {
    use super::CandidateCursor;

    #[test]
    fn merged_request_shapes_deduplicate_in_source_order() {
        let cursor = |indices: &[usize]| CandidateCursor::new(indices.into());
        let primary = cursor(&[2, 5, 9]).merge(cursor(&[1, 2, 8]));
        let alternate = cursor(&[3, 8]).merge(cursor(&[0, 3, 9, 10]));
        let candidates = primary.merge(alternate).collect::<Vec<_>>();
        assert_eq!(candidates, [0, 1, 2, 3, 5, 8, 9, 10]);
    }
}
