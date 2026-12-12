//! Read-only lookup of complete, committed Session identities. Positional
//! observations never authorize a substitution at a different location.
use super::*;
use std::sync::{Arc, Mutex};

/// Negative filter only. A length collision still requires the typed key to match.
#[derive(Default, Clone, Copy)]
pub(super) struct KeyFilter {
    strings: u64,
    integers: bool,
}

impl KeyFilter {
    pub(super) fn include(&mut self, token: &str) {
        if token.starts_with('"') {
            if token.contains('\\') {
                // The JSON spelling may be longer than the decoded string.
                self.strings = u64::MAX;
            } else {
                self.strings |= 1 << ((token.len() - 2) % 64);
            }
        } else if token.starts_with('-') || token.as_bytes()[0].is_ascii_digit() {
            self.integers = true;
        }
    }

    fn accepts(self, value: &Value) -> bool {
        match value {
            Value::String(s) => {
                !s.is_empty()
                    && s.len() <= super::super::MAX_STRING_BYTES
                    && self.strings & (1 << (s.len() % 64)) != 0
            }
            Value::Number(n) => self.integers && (n.is_i64() || n.is_u64()),
            _ => false,
        }
    }
}

/// A document lookup reads the current run. Decode, traversal and hashing
/// stay outside the store lock, including on large documents with no hits.
pub struct SessionReferences {
    store: Arc<Mutex<IdentityStore>>,
    filter: KeyFilter,
    revision: u64,
}

impl SessionReferences {
    pub fn new(store: &Arc<Mutex<IdentityStore>>) -> Self {
        let state = store.lock().expect("identity contracts");
        let filter = state
            .scopes
            .get(&IdentityScope::Session)
            .map(|s| s.reference_keys)
            .unwrap_or_default();
        Self {
            store: store.clone(),
            filter,
            revision: state.revision(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.filter.strings == 0 && !self.filter.integers
    }

    pub fn is_current(&self) -> bool {
        self.store.lock().expect("identity contracts").revision() == self.revision
    }

    pub fn key(&self, value: &Value) -> Option<PreparedIdentityLookup> {
        if !self.filter.accepts(value) {
            return None;
        }
        let token = serde_json::to_vec(value).ok()?;
        Some(PreparedIdentityLookup(fingerprint(digest::digest(
            &SHA256, &token,
        ))))
    }

    pub fn target(&self, source: &PreparedIdentityLookup) -> Result<Option<Value>> {
        let encoded = self
            .store
            .lock()
            .expect("identity contracts")
            .observed_target(&IdentityScope::Session, source, None)
            .map(str::to_owned);
        Ok(encoded.as_deref().map(serde_json::from_str).transpose()?)
    }

    pub fn matches(&self, source: &Value, target: &Value) -> bool {
        let a = self.key(source);
        let b = if source == target {
            a
        } else {
            self.key(target)
        };
        if a.is_none() && b.is_none() {
            return true;
        }
        let store = self.store.lock().expect("identity contracts");
        let Some(session) = store.scopes.get(&IdentityScope::Session) else {
            return true;
        };
        if let Some((expected, _)) = a.and_then(|v| session.forward.get(&v.0)) {
            return b.is_some_and(|v| *expected == v.0);
        }
        b.is_none_or(|v| !session.reverse.contains_key(&v.0))
    }
}
