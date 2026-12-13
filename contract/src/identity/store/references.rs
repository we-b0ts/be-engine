//! Read-only lookup of complete, committed Session identities. Positional
//! observations never authorize a substitution at a different location.
use super::*;
use std::sync::{Arc, Mutex};

/// Negative filter only. A length and prefix collision still requires the typed key to match.
#[derive(Default, Clone, Copy)]
pub(super) struct KeyFilter {
    strings: u64,
    initial_bytes: u64,
    integers: bool,
}

impl KeyFilter {
    pub(super) fn include(&mut self, token: &str) {
        if token.starts_with('"') {
            if token.contains('\\') {
                // The JSON spelling may be longer than the decoded string.
                self.strings = u64::MAX;
                self.initial_bytes = u64::MAX;
            } else {
                self.strings |= 1 << ((token.len() - 2) % 64);
                self.initial_bytes |= 1 << (token.as_bytes()[1] % 64);
            }
        } else if token.starts_with('-') || token.as_bytes()[0].is_ascii_digit() {
            self.integers = true;
        }
    }

    fn accepts_text(self, s: &str) -> bool {
        !s.is_empty()
            && s.len() <= super::super::MAX_STRING_BYTES
            && self.strings & (1 << (s.len() % 64)) != 0
            && self.initial_bytes & (1 << (s.as_bytes()[0] % 64)) != 0
    }

    fn accepts(self, value: &Value) -> bool {
        match value {
            Value::String(s) => self.accepts_text(s),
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

    // Object names never create a relationship. A committed correspondence
    // for the entire name takes precedence over an embedded UUID.
    pub(crate) fn object_name(&self, name: &str) -> Result<Option<String>> {
        if let Some(mapped) = self.mapped_string(name)? {
            return Ok(Some(mapped));
        }
        let Some((prefix, suffix)) = Self::uuid_suffix(name) else {
            return Ok(None);
        };
        let Some(mapped) = self.mapped_string(suffix)? else {
            return Ok(None);
        };
        ensure!(
            mapped.len() == 36 && uuid::Uuid::parse_str(&mapped).is_ok(),
            "expected UUID identity suffix"
        );
        Ok(Some(format!("{prefix}{mapped}")))
    }

    pub fn may_have_uuid_suffix(bytes: &[u8]) -> bool {
        bytes.len() >= 38 && matches!(bytes[bytes.len() - 37], b':' | b'/')
    }

    /// Match only a complete, canonical-shape UUID at a segment boundary.
    /// The returned prefix includes the separator and must stay byte-exact.
    fn uuid_suffix(text: &str) -> Option<(&str, &str)> {
        if !Self::may_have_uuid_suffix(text.as_bytes()) {
            return None;
        }
        let (prefix, id) = text.split_at(text.len() - 36);
        uuid::Uuid::parse_str(id).ok()?;
        Some((prefix, id))
    }

    fn mapped_string(&self, source: &str) -> Result<Option<String>> {
        if !self.filter.accepts_text(source) {
            return Ok(None);
        }
        let key = PreparedIdentityLookup::string(source)?;
        let state = self.store.lock().expect("identity contracts");
        let Some(session) = state.scopes.get(&IdentityScope::Session) else {
            return Ok(None);
        };
        let Some((_, encoded)) = session.forward.get(&key.0) else {
            ensure!(
                !session.reverse.contains_key(&key.0),
                "conflicting Session identity reference"
            );
            return Ok(None);
        };
        let encoded = encoded.clone();
        drop(state);
        Ok(Some(serde_json::from_str(&encoded)?))
    }

    /// Unmapped suffixes follow the ordinary comparison rules. If either
    /// side already belongs to a mapping, check direction and the full prefix.
    pub fn suffix_match(&self, source: &str, target: &str) -> Option<bool> {
        let before = Self::uuid_suffix(source);
        let after = Self::uuid_suffix(target);
        if let Some((prefix, id)) = before {
            match self.mapped_string(id) {
                Ok(Some(expected)) => {
                    return Some(after.is_some_and(|(p, v)| p == prefix && v == expected));
                }
                Err(_) => return Some(false),
                Ok(None) => {}
            }
        }
        if let Some((_, id)) = after
            && self.filter.accepts_text(id)
            && let Ok(key) = PreparedIdentityLookup::string(id)
            && self
                .store
                .lock()
                .expect("identity contracts")
                .scopes
                .get(&IdentityScope::Session)
                .is_some_and(|s| s.reverse.contains_key(&key.0))
        {
            return Some(false);
        }
        None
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
