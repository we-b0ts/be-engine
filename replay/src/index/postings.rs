use super::Retired;
use std::{
    borrow::Borrow,
    collections::{HashMap, hash_map::Entry},
    hash::Hash,
    sync::Arc,
};

#[derive(Debug, Default)]
struct Bucket {
    frozen: Arc<[usize]>,
    pending: Vec<usize>,
}

#[derive(Debug)]
pub struct Postings<K> {
    buckets: HashMap<K, Bucket>,
    changed: Vec<K>,
}

impl<K> Default for Postings<K> {
    fn default() -> Self {
        Self {
            buckets: HashMap::new(),
            changed: Vec::new(),
        }
    }
}

impl<K: Clone + Eq + Hash> Postings<K> {
    pub fn register(&mut self, key: K, index: usize) {
        let mut entry = match self.buckets.entry(key) {
            Entry::Occupied(entry) => entry,
            Entry::Vacant(entry) => entry.insert_entry(Bucket::default()),
        };
        let bucket = entry.get();
        let previous = bucket.pending.last().or_else(|| bucket.frozen.last());
        if previous == Some(&index) {
            return;
        }
        assert!(previous.is_none_or(|previous| *previous < index));
        if bucket.pending.is_empty() {
            self.changed.push(entry.key().clone());
        }
        entry.get_mut().pending.push(index);
    }

    pub fn seal(&mut self) {
        for key in self.changed.drain(..) {
            let bucket = self.buckets.get_mut(&key).expect("changed native bucket");
            let mut indices = Vec::with_capacity(bucket.frozen.len() + bucket.pending.len());
            indices.extend_from_slice(&bucket.frozen);
            indices.append(&mut bucket.pending);
            bucket.frozen = indices.into();
        }
    }

    pub fn lookup<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Arc<[usize]>
    where
        K: Borrow<Q>,
    {
        self.buckets.get(key).map_or_else(
            || Arc::from([]),
            |bucket| {
                assert!(bucket.pending.is_empty(), "native index was not prepared");
                bucket.frozen.clone()
            },
        )
    }

    /// Rebuild each affected posting at most once. Old cursors keep their
    /// immutable snapshot, and untouched buckets keep the very same Arc.
    pub(crate) fn discard(&mut self, retired: Retired<'_>) {
        debug_assert!(self.changed.is_empty(), "native index was not prepared");
        self.buckets.retain(|_, bucket| {
            let indices = &bucket.frozen;
            if let Some(start) = indices.iter().position(|&index| retired.contains(index)) {
                bucket.frozen = indices[..start]
                    .iter()
                    .copied()
                    .chain(
                        indices[start + 1..]
                            .iter()
                            .copied()
                            .filter(|&index| !retired.contains(index)),
                    )
                    .collect();
            }
            !bucket.frozen.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_retirement_preserves_snapshots_and_unrelated_buckets() {
        let mut postings = Postings::default();
        for index in 1..=10 {
            postings.register(index % 3, index);
        }
        postings.seal();
        let old = postings.lookup(&1);
        let unrelated = postings.lookup(&2);
        postings.discard(Retired::new(&[3, 4, 6, 9, 10]));
        assert_eq!(&*old, &[1, 4, 7, 10]);
        assert_eq!(&*postings.lookup(&1), &[1, 7]);
        assert!(Arc::ptr_eq(&unrelated, &postings.lookup(&2)));
        assert!(!postings.buckets.contains_key(&0));
        postings.register(1, 13);
        postings.seal();
        assert_eq!(&*postings.lookup(&1), &[1, 7, 13]);
    }
}
