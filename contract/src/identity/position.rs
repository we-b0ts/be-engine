//! Comparison-only scalar correspondences. Retain fingerprints, never payloads.
use ring::digest::{self, Context, SHA256};
use traffic_value::{Number, Value};

use super::IdentityPair;

#[derive(Clone, Debug, Default)]
pub struct PositionalIdentities(Vec<PositionalPair>);

type Fingerprint = [u8; 32];

#[derive(Clone)]
struct PositionalPair {
    source: Fingerprint,
    target: Fingerprint,
    position: Position,
}

impl std::fmt::Debug for PositionalPair {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PositionalPair")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
enum Position {
    Value(String),
    Member(Box<MemberPosition>),
    Scoped(Fingerprint),
}

#[derive(Clone, Debug)]
struct MemberPosition {
    outer: String,
    format: &'static str,
    inner: String,
}

impl Position {
    fn retained_bytes(&self) -> usize {
        match self {
            Self::Value(pointer) => pointer.capacity(),
            Self::Member(member) => {
                std::mem::size_of::<MemberPosition>()
                    + member.outer.capacity()
                    + member.inner.capacity()
            }
            Self::Scoped(_) => 0,
        }
    }

    fn frame<'codec>(&self, digest: &mut Context, resolve: &impl Fn(&str) -> Option<&'codec str>) {
        match self {
            Self::Value(pointer) => frame(digest, resolve(pointer).unwrap_or(pointer).as_bytes()),
            Self::Member(member) => {
                frame(
                    digest,
                    resolve(&member.outer).unwrap_or(&member.outer).as_bytes(),
                );
                frame(digest, member.format.as_bytes());
                frame(digest, member.inner.as_bytes());
            }
            // Scope the same input used by the serialized IdentityPair.
            Self::Scoped(fingerprint) => frame(digest, &hex_bytes(fingerprint)),
        }
    }

    fn fingerprint(&self) -> Fingerprint {
        match self {
            Self::Value(pointer) => fingerprint(digest::digest(&SHA256, pointer.as_bytes())),
            Self::Member(_) => {
                let mut digest = Context::new(&SHA256);
                self.frame(&mut digest, &|_| None);
                fingerprint(digest.finish())
            }
            Self::Scoped(fingerprint) => *fingerprint,
        }
    }
}

impl PositionalIdentities {
    /// Fingerprint an unchanged JSON string representation used in an identity proof.
    pub fn string_fingerprint(value: &str) -> String {
        let mut digest = Context::new(&SHA256);
        digest.update(&[4]);
        digest.update(value.as_bytes());
        hex_string(&fingerprint(digest.finish()))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn retained_bytes(&self) -> usize {
        self.0.capacity() * std::mem::size_of::<PositionalPair>()
            + self
                .0
                .iter()
                .map(|pair| pair.position.retained_bytes())
                .sum::<usize>()
    }

    pub(crate) fn pairs(&self) -> impl Iterator<Item = IdentityPair> + '_ {
        self.selected_pairs(false)
    }

    pub(crate) fn changed_pairs(&self) -> impl Iterator<Item = IdentityPair> + '_ {
        self.selected_pairs(true)
    }

    fn selected_pairs(&self, changed_only: bool) -> impl Iterator<Item = IdentityPair> + '_ {
        self.0
            .iter()
            .filter(move |pair| !changed_only || pair.source != pair.target)
            .map(|pair| IdentityPair {
                source: hex_string(&pair.source),
                target: hex_string(&pair.target),
                position: Some(hex_string(&pair.position.fingerprint())),
            })
    }

    pub(crate) fn merge(&mut self, other: Self) {
        self.0.extend(other.0);
    }

    pub(crate) fn scope(&mut self, segments: &[&str]) {
        self.scope_paths(segments, |_| None);
    }

    pub(crate) fn scope_member(&mut self, outer: &str, format: &'static str) {
        for pair in &mut self.0 {
            if let Position::Value(inner) = &mut pair.position {
                pair.position = Position::Member(Box::new(MemberPosition {
                    outer: outer.to_owned(),
                    format,
                    inner: std::mem::take(inner),
                }));
            }
        }
    }

    pub(crate) fn scope_paths<'codec>(
        &mut self,
        segments: &[&str],
        resolve: impl Fn(&str) -> Option<&'codec str>,
    ) {
        if self.is_empty() {
            return;
        }
        let mut namespace = Context::new(&SHA256);
        namespace.update(b"traffic.replay.identity-position.v1");
        for segment in segments {
            frame(&mut namespace, segment.as_bytes());
        }
        for pair in &mut self.0 {
            let mut digest = namespace.clone();
            pair.position.frame(&mut digest, &resolve);
            pair.position = Position::Scoped(fingerprint(digest.finish()));
        }
    }

    pub(crate) fn observe(&mut self, pointer: &str, source: &Value, target: &Value) -> bool {
        let Some(source_key) = scalar(source) else {
            return false;
        };
        let target_key = if source == target {
            source_key
        } else if let Some(key) = scalar(target) {
            key
        } else {
            return false;
        };
        self.push(pointer, source_key, target_key);
        true
    }

    pub(crate) fn observe_bytes(&mut self, pointer: &str, source: &[u8], target: &[u8]) {
        let key = |bytes: &[u8]| -> Fingerprint {
            let mut digest = Context::new(&SHA256);
            digest.update(&[5]);
            digest.update(bytes);
            fingerprint(digest.finish())
        };
        let source_key = key(source);
        let target_key = if source == target {
            source_key
        } else {
            key(target)
        };
        self.push(pointer, source_key, target_key);
    }

    fn push(&mut self, pointer: &str, source: Fingerprint, target: Fingerprint) {
        self.0.push(PositionalPair {
            source,
            target,
            position: Position::Value(pointer.to_owned()),
        });
    }
}

fn hex_bytes(fingerprint: &Fingerprint) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = [0; 64];
    for (&byte, pair) in fingerprint.iter().zip(output.as_chunks_mut::<2>().0) {
        pair[0] = HEX[usize::from(byte >> 4)];
        pair[1] = HEX[usize::from(byte & 0xf)];
    }
    output
}

fn hex_string(fingerprint: &Fingerprint) -> String {
    String::from_utf8(hex_bytes(fingerprint).to_vec()).expect("hex digits are ASCII")
}

pub(super) fn fingerprint(digest: digest::Digest) -> Fingerprint {
    digest
        .as_ref()
        .try_into()
        .expect("32-byte SHA-256 fingerprint")
}

fn frame(digest: &mut Context, bytes: &[u8]) {
    digest.update(&(bytes.len() as u64).to_le_bytes());
    digest.update(bytes);
}

fn scalar(value: &Value) -> Option<Fingerprint> {
    let mut digest = Context::new(&SHA256);
    match value {
        Value::Bool(value) => digest.update(&[0, u8::from(*value)]),
        Value::Number(Number::Signed(value)) => {
            digest.update(&[1]);
            digest.update(&value.to_le_bytes());
        }
        Value::Number(Number::Unsigned(value)) => {
            digest.update(&[2]);
            digest.update(&value.to_le_bytes());
        }
        Value::Number(Number::Float(value)) => {
            digest.update(&[3]);
            let bits = if *value == 0.0 { 0 } else { value.to_bits() };
            digest.update(&bits.to_le_bytes());
        }
        Value::String(value) => {
            digest.update(&[4]);
            digest.update(value.as_bytes());
        }
        Value::Bytes(value) => {
            digest.update(&[5]);
            digest.update(value);
        }
        Value::Null | Value::Array(_) | Value::Object(_) => return None,
    }
    Some(fingerprint(digest.finish()))
}
