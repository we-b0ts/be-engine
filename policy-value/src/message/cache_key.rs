//! Compare the cache key selected by a native protocol's request adapter.
use traffic_contract::compare::{Comparison, Difference};
use traffic_protocol::message::{CacheKeySlot, ProjectedMessage};

pub(super) struct PreparedKey {
    location: String,
}

impl PreparedKey {
    pub(super) fn new(slot: CacheKeySlot) -> Self {
        Self {
            location: slot.location,
        }
    }

    pub(super) fn location(&self) -> &str {
        &self.location
    }

    pub(super) fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.location.capacity()
    }

    pub(super) fn excludes(&self, source: &ProjectedMessage, target_key: &[u8]) -> bool {
        !compatible(&source.values[&self.location].bytes, target_key)
    }

    pub(super) fn compare(
        &self,
        source: &ProjectedMessage,
        target: &ProjectedMessage,
    ) -> Comparison {
        let source = &source.values[&self.location];
        let target = &target.values[&self.location];
        if source.scalar_encoding != target.scalar_encoding
            || !compatible(&source.bytes, &target.bytes)
        {
            return Comparison {
                differences: vec![Difference {
                    pointer: self.location.clone(),
                    reason: "cache key differs; verify generated inputs and key construction"
                        .into(),
                }],
                ..Default::default()
            };
        }
        Comparison::default()
    }
}

fn compatible(source: &[u8], target: &[u8]) -> bool {
    source == target
}

#[test]
fn matching_affixes_do_not_authorize_another_cache_key() {
    assert!(compatible(b"jobs:123", b"jobs:123"));
    assert!(!compatible(b"jobs:123", b"jobs:456"));
    assert!(!compatible(b"123_session", b"456_session"));
}
