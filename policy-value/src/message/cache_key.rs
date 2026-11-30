//! Compare the cache key selected by a native protocol's request adapter.
use traffic_contract::compare::{Comparison, Difference};
use traffic_protocol::{
    connection::Endpoint,
    message::{CacheKeySlot, ProjectedMessage},
};

const RULE_ID: &str = "builtin.cache_key";

pub(super) struct PreparedKey {
    location: String,
    namespace: String,
}

impl PreparedKey {
    pub(super) fn new(slot: CacheKeySlot, endpoint: &Endpoint) -> anyhow::Result<Self> {
        Ok(Self {
            location: slot.location,
            namespace: traffic_contract::fingerprint::digest(
                "traffic-replay/cache-key-namespace/v1",
                &(endpoint, slot.namespace),
            )?,
        })
    }

    pub(super) fn location(&self) -> &str {
        &self.location
    }

    pub(super) fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.location.capacity() + self.namespace.capacity()
    }

    pub(super) fn excludes(&self, source: &ProjectedMessage, target_key: &[u8]) -> bool {
        !compatible(&source.values[&self.location].bytes, target_key)
    }

    pub(super) fn compare(
        &self,
        carrier: &str,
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
                    reason: "first cache key has no common delimited prefix or suffix".into(),
                }],
                ..Default::default()
            };
        }
        let mut compared = Comparison::default();
        compared.observe_positional_bytes("", &source.bytes, &target.bytes);
        // A physical key is in the same namespace even across command shapes.
        compared.scope_identity_positions(&[RULE_ID, carrier, &self.namespace]);
        if source.bytes != target.bytes {
            compared.inferences.record(RULE_ID, &self.location);
            compared.inferences.scope(None, Some(carrier), None);
            compared.evaluated.insert(RULE_ID.into());
        }
        compared
    }
}

fn compatible(source: &[u8], target: &[u8]) -> bool {
    source == target
        || common_affix(source.iter(), target.iter())
        || common_affix(source.iter().rev(), target.iter().rev())
}

fn common_affix<'a>(
    source: impl Iterator<Item = &'a u8>,
    target: impl Iterator<Item = &'a u8>,
) -> bool {
    let mut segment = false;
    for (source, target) in source.zip(target) {
        if source != target {
            break;
        }
        if matches!(source, b':' | b',' | b'_' | b'-' | b'.' | b'/' | b'|') {
            if segment {
                return true;
            }
        } else {
            segment = true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::compatible;

    #[test]
    fn common_prefix_or_suffix_must_include_a_segment_and_its_boundary() {
        for (source, target) in [
            ("same", "same"),
            ("session:123", "session:456"),
            ("123_session", "456_session"),
            ("tasks,pending", "tasks,ready"),
            ("red-queue", "blue-queue"),
        ] {
            assert!(compatible(source.as_bytes(), target.as_bytes()));
        }
        for (source, target) in [
            ("session1", "session2"),
            ("prefix:100", "prelude:200"),
            ("123_session", "456_sessio"),
            ("_old:", "_new:"),
        ] {
            assert!(!compatible(source.as_bytes(), target.as_bytes()));
        }
    }
}
