//! Case-local identity equality and injectivity, independent of payload text.
use super::*;
#[cfg(test)]
use crate::rule::IdentityFormat;
use sha2::{Digest, Sha256};

#[derive(Clone, Default)]
pub struct Bijection {
    forward: BTreeMap<[u8; 32], [u8; 32]>,
    reverse: BTreeMap<[u8; 32], [u8; 32]>,
    tokens: BTreeMap<[u8; 32], (String, String)>,
    bytes: usize,
}

pub(super) struct Binding {
    source_hash: [u8; 32],
    target_hash: [u8; 32],
    source: String,
    target: String,
}

impl std::fmt::Debug for Bijection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Bijection")
            .field("entities", &self.forward.len())
            .finish()
    }
}

#[cfg(test)]
mod tests;

impl Bijection {
    pub(super) fn prefetch_retained_bytes(&self) -> usize {
        if self.forward.is_empty() {
            return 0;
        }
        let nodes = btree_retained_bytes::<[u8; 32], [u8; 32]>(self.forward.len())
            .saturating_add(btree_retained_bytes::<[u8; 32], [u8; 32]>(
                self.reverse.len(),
            ))
            .saturating_add(btree_retained_bytes::<[u8; 32], (String, String)>(
                self.tokens.len(),
            ));
        self.tokens.values().fold(nodes, |bytes, (source, target)| {
            bytes
                .saturating_add(source.capacity())
                .saturating_add(target.capacity())
        })
    }

    fn validate_binding(&self, source: [u8; 32], target: [u8; 32]) -> Result<(), &'static str> {
        if self.forward.get(&source).is_some_and(|v| *v != target)
            || self.reverse.get(&target).is_some_and(|v| *v != source)
        {
            return Err("identity equality relationship changed");
        }
        if !self.forward.contains_key(&source) && self.forward.len() >= 4096 {
            return Err("identity relationship exceeds 4096 entities per interaction");
        }
        Ok(())
    }

    fn bind(&mut self, source: [u8; 32], target: [u8; 32]) -> Result<(), &'static str> {
        self.validate_binding(source, target)?;
        self.forward.insert(source, target);
        self.reverse.insert(target, source);
        Ok(())
    }

    pub fn observe(&mut self, source: &Value, target: &Value) -> Result<(), &'static str> {
        if let Some(binding) = self.preview(source, target)? {
            self.commit(binding);
        }
        Ok(())
    }

    pub(super) fn preview(
        &self,
        source: &Value,
        target: &Value,
    ) -> Result<Option<Binding>, &'static str> {
        if std::mem::discriminant(source) != std::mem::discriminant(target) {
            return Err("identity scalar representation changed");
        }
        let shared = std::ptr::eq(source, target);
        let source = key(source, "").map_err(|_| "identity scalar representation is invalid")?;
        let source_hash = Sha256::digest(source.as_bytes()).into();
        let (target, target_hash) = if shared {
            (source.clone(), source_hash)
        } else {
            let target =
                key(target, "").map_err(|_| "identity scalar representation is invalid")?;
            let hash = Sha256::digest(target.as_bytes()).into();
            (target, hash)
        };
        self.validate_binding(source_hash, target_hash)?;
        if self.tokens.contains_key(&source_hash) {
            return Ok(None);
        }
        if self.bytes + source.len() + target.len() > 16 * 1024 * 1024 {
            return Err("identity observation byte bound exceeded");
        }
        Ok(Some(Binding {
            source_hash,
            target_hash,
            source,
            target,
        }))
    }

    pub(super) fn commit(&mut self, binding: Binding) {
        self.bytes += binding.source.len() + binding.target.len();
        self.forward
            .insert(binding.source_hash, binding.target_hash);
        self.reverse
            .insert(binding.target_hash, binding.source_hash);
        self.tokens
            .insert(binding.source_hash, (binding.source, binding.target));
    }

    fn store_tokens(
        &mut self,
        hash: [u8; 32],
        source: String,
        target: String,
    ) -> Result<(), &'static str> {
        if !self.tokens.contains_key(&hash) {
            let added = source.len() + target.len();
            if self.bytes + added > 16 * 1024 * 1024 {
                return Err("identity observation byte bound exceeded");
            }
            self.bytes += added;
            self.tokens.insert(hash, (source, target));
        }
        Ok(())
    }

    pub(super) fn merge(&mut self, other: Self) -> Result<(), &'static str> {
        for (source, target) in other.forward {
            self.bind(source, target)?;
        }
        for (hash, (source, target)) in other.tokens {
            self.store_tokens(hash, source, target)?;
        }
        Ok(())
    }

    pub(super) fn pairs(&self) -> impl Iterator<Item = crate::identity::IdentityPair> {
        self.tokens
            .values()
            .map(move |(source, target)| crate::identity::IdentityPair {
                position: None,
                source: source.clone(),
                target: target.clone(),
            })
    }
}

pub use crate::identity::key;
