//! Comparison-only scalar correspondences. Retain fingerprints, never payloads.
use sha2::{Digest, Sha256};
use traffic_value::{Number, Value};

use super::IdentityPair;

#[derive(Clone, Debug, Default)]
pub struct PositionalIdentities(Vec<(IdentityPair, Option<Position>)>);

#[derive(Clone, Debug)]
enum Position {
    Value(String),
    Member(Box<MemberPosition>),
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
        }
    }

    fn frame<'codec>(&self, digest: &mut Sha256, resolve: &impl Fn(&str) -> Option<&'codec str>) {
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
        }
    }
}

impl PositionalIdentities {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn retained_bytes(&self) -> usize {
        self.0.capacity() * std::mem::size_of::<(IdentityPair, Option<Position>)>()
            + self
                .0
                .iter()
                .map(|(pair, pointer)| {
                    pair.source.capacity()
                        + pair.target.capacity()
                        + pair.position.as_ref().map_or(0, String::capacity)
                        + pointer.as_ref().map_or(0, Position::retained_bytes)
                })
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
            .filter(move |(pair, _)| !changed_only || pair.source != pair.target)
            .map(|(pair, pointer)| {
                let mut pair = pair.clone();
                if let Some(position) = pointer {
                    let mut digest = Sha256::new();
                    match position {
                        Position::Value(pointer) => digest.update(pointer.as_bytes()),
                        Position::Member(_) => position.frame(&mut digest, &|_| None),
                    }
                    pair.position = Some(format!("{:x}", digest.finalize()));
                }
                pair
            })
    }

    pub(crate) fn merge(&mut self, other: Self) {
        self.0.extend(other.0);
    }

    pub(crate) fn scope(&mut self, segments: &[&str]) {
        self.scope_paths(segments, |_| None);
    }

    pub(crate) fn scope_member(&mut self, outer: &str, format: &'static str) {
        for (_, position) in &mut self.0 {
            if let Some(Position::Value(inner)) = position {
                *position = Some(Position::Member(Box::new(MemberPosition {
                    outer: outer.to_owned(),
                    format,
                    inner: std::mem::take(inner),
                })));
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
        let mut namespace = Sha256::new();
        namespace.update(b"traffic.replay.identity-position.v1");
        for segment in segments {
            frame(&mut namespace, segment.as_bytes());
        }
        for (pair, pointer) in &mut self.0 {
            let mut digest = namespace.clone();
            if let Some(position) = pointer.take() {
                position.frame(&mut digest, &resolve);
            } else {
                frame(
                    &mut digest,
                    pair.position
                        .as_deref()
                        .expect("positioned identity")
                        .as_bytes(),
                );
            }
            pair.position = Some(format!("{:x}", digest.finalize()));
        }
    }

    pub(crate) fn observe(&mut self, pointer: &str, source: &Value, target: &Value) -> bool {
        let Some(source_key) = scalar(source) else {
            return false;
        };
        let target_key = if source == target {
            source_key.clone()
        } else if let Some(key) = scalar(target) {
            key
        } else {
            return false;
        };
        self.push(pointer, source_key, target_key);
        true
    }

    pub(crate) fn observe_bytes(&mut self, pointer: &str, source: &[u8], target: &[u8]) {
        let key = |bytes: &[u8]| {
            let mut digest = Sha256::new();
            digest.update([5]);
            digest.update(bytes);
            format!("{:x}", digest.finalize())
        };
        let source_key = key(source);
        let target_key = if source == target {
            source_key.clone()
        } else {
            key(target)
        };
        self.push(pointer, source_key, target_key);
    }

    fn push(&mut self, pointer: &str, source: String, target: String) {
        self.0.push((
            IdentityPair {
                source,
                target,
                position: None,
            },
            Some(Position::Value(pointer.to_owned())),
        ));
    }
}

fn frame(digest: &mut Sha256, bytes: &[u8]) {
    digest.update((bytes.len() as u64).to_le_bytes());
    digest.update(bytes);
}

fn scalar(value: &Value) -> Option<String> {
    let mut digest = Sha256::new();
    match value {
        Value::Bool(value) => digest.update([0, u8::from(*value)]),
        Value::Number(Number::Signed(value)) => {
            digest.update([1]);
            digest.update(value.to_le_bytes());
        }
        Value::Number(Number::Unsigned(value)) => {
            digest.update([2]);
            digest.update(value.to_le_bytes());
        }
        Value::Number(Number::Float(value)) => {
            digest.update([3]);
            let bits = if *value == 0.0 { 0 } else { value.to_bits() };
            digest.update(bits.to_le_bytes());
        }
        Value::String(value) => {
            digest.update([4]);
            digest.update(value.as_bytes());
        }
        Value::Bytes(value) => {
            digest.update([5]);
            digest.update(value);
        }
        Value::Null | Value::Array(_) | Value::Object(_) => return None,
    }
    Some(format!("{:x}", digest.finalize()))
}
