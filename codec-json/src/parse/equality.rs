//! A positive proof for plain JSON comparisons. Leave non-JSON, differences,
//! and budget failures to the normal codec and its diagnostic path.
use std::{borrow::Cow, fmt};

use serde::{
    Deserialize, Deserializer,
    de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor},
};
use traffic_value::{Number, Value};

pub(crate) fn matches_prepared(source: &Value, target: &[u8], max_nodes: usize) -> bool {
    matches!(source, Value::Object(_) | Value::Array(_))
        && scan(target, Mode::Compare(Node::from(source)), max_nodes).is_some()
}

/// Recognize complete, strictly valid containers only. Scalar recognition
/// depends on the surrounding protocol and belongs to the codec registry.
pub fn proves_equal(source: &[u8], target: &[u8], max_nodes: usize) -> bool {
    if !matches!(
        source.iter().find(|b| !b.is_ascii_whitespace()),
        Some(b'{' | b'[')
    ) {
        return false;
    }
    if source == target {
        return scan(source, Mode::Validate, max_nodes).is_some();
    }
    let Some(index) = scan(source, Mode::Index, max_nodes) else {
        return false;
    };
    scan(target, Mode::Compare(index), max_nodes).is_some()
}

fn scan<'a>(bytes: &'a [u8], mode: Mode<'a>, mut remaining: usize) -> Option<Node<'a>> {
    if bytes.len() > crate::MAX_VALUE_BYTES || !super::numbers::preserves_decimal_tokens(bytes) {
        return None;
    }
    let mut reader = serde_json::Deserializer::from_slice(bytes);
    let node = Scan {
        mode,
        remaining: &mut remaining,
        keys: &mut Vec::new(),
    }
    .deserialize(&mut reader)
    .ok()?;
    reader.end().ok()?;
    Some(node)
}

// Only Source needs an index. Target consumes it as serde visits each value.
// Unescaped strings and keys point into the input buffers.
#[derive(PartialEq)]
enum Node<'a> {
    Null,
    Bool(bool),
    Signed(i64),
    Unsigned(u64),
    Float(f64),
    Text(Cow<'a, str>),
    Array(Vec<Node<'a>>),
    Object(Vec<(Cow<'a, str>, Node<'a>)>),
    Prepared(&'a Value),
    Consumed,
}

// A request already owns an immutable decoded Source. Borrow its containers
// directly and project only the scalar currently being compared.
impl<'a> From<&'a Value> for Node<'a> {
    fn from(value: &'a Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::Bool(v) => Self::Bool(*v),
            Value::Number(Number::Signed(v)) => Self::Signed(*v),
            Value::Number(Number::Unsigned(v)) => Self::Unsigned(*v),
            Value::Number(Number::Float(v)) => Self::Float(*v),
            Value::String(v) => Self::Text(Cow::Borrowed(v)),
            _ => Self::Prepared(value),
        }
    }
}

#[derive(Deserialize)]
struct Key<'a>(#[serde(borrow)] Cow<'a, str>);

enum Mode<'a> {
    Validate,
    Index,
    Compare(Node<'a>),
}

struct Scan<'s, 'a> {
    mode: Mode<'a>,
    remaining: &'s mut usize,
    // Reuse a single key stack across all objects when both buffers match.
    keys: &'s mut Vec<Cow<'a, str>>,
}

impl<'a> Scan<'_, 'a> {
    fn compare_array<'de, A: SeqAccess<'de>>(
        seq: &mut A,
        values: impl IntoIterator<Item = Node<'de>>,
        remaining: &mut usize,
        keys: &mut Vec<Cow<'de, str>>,
    ) -> Result<Node<'de>, A::Error> {
        for value in values {
            if seq
                .next_element_seed(Scan {
                    mode: Mode::Compare(value),
                    remaining,
                    keys,
                })?
                .is_none()
            {
                return Err(A::Error::custom("shorter JSON array"));
            }
        }
        // serde_json requires the array terminator after this visitor.
        Ok(Node::Consumed)
    }

    fn scalar<E: Error>(self, value: Node<'a>) -> Result<Node<'a>, E> {
        match self.mode {
            Mode::Index => Ok(value),
            Mode::Compare(expected) if expected != value => Err(E::custom("different JSON scalar")),
            _ => Ok(Node::Consumed),
        }
    }
}

impl<'de> DeserializeSeed<'de> for Scan<'_, 'de> {
    type Value = Node<'de>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        if *self.remaining == 0 {
            return Err(D::Error::custom("JSON comparison budget exceeded"));
        }
        *self.remaining -= 1;
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Scan<'_, 'de> {
    type Value = Node<'de>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a matching JSON value")
    }

    fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
        self.scalar(Node::Null)
    }
    fn visit_bool<E: Error>(self, v: bool) -> Result<Self::Value, E> {
        self.scalar(Node::Bool(v))
    }
    fn visit_i64<E: Error>(self, v: i64) -> Result<Self::Value, E> {
        self.scalar(Node::Signed(v))
    }
    fn visit_u64<E: Error>(self, v: u64) -> Result<Self::Value, E> {
        self.scalar(Node::Unsigned(v))
    }
    fn visit_f64<E: Error>(self, v: f64) -> Result<Self::Value, E> {
        self.scalar(Node::Float(v))
    }
    fn visit_borrowed_str<E: Error>(self, v: &'de str) -> Result<Self::Value, E> {
        self.scalar(Node::Text(Cow::Borrowed(v)))
    }
    fn visit_str<E: Error>(self, v: &str) -> Result<Self::Value, E> {
        match self.mode {
            Mode::Index => Ok(Node::Text(Cow::Owned(v.to_owned()))),
            Mode::Validate => Ok(Node::Consumed),
            Mode::Compare(Node::Text(expected)) if expected == v => Ok(Node::Consumed),
            _ => Err(E::custom("different JSON string")),
        }
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let Self {
            mode,
            remaining,
            keys,
        } = self;
        match mode {
            Mode::Compare(Node::Array(values)) => {
                Self::compare_array(&mut seq, values, remaining, keys)
            }
            Mode::Compare(Node::Prepared(Value::Array(values))) => {
                Self::compare_array(&mut seq, values.iter().map(Node::from), remaining, keys)
            }
            Mode::Compare(_) => Err(A::Error::custom("different JSON type")),
            Mode::Validate => {
                while seq
                    .next_element_seed(Scan {
                        mode: Mode::Validate,
                        remaining,
                        keys,
                    })?
                    .is_some()
                {}
                Ok(Node::Consumed)
            }
            Mode::Index => {
                let mut values = Vec::new();
                while let Some(value) = seq.next_element_seed(Scan {
                    mode: Mode::Index,
                    remaining,
                    keys,
                })? {
                    values.push(value);
                }
                Ok(Node::Array(values))
            }
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let Self {
            mode,
            remaining,
            keys,
        } = self;
        match mode {
            Mode::Validate | Mode::Compare(Node::Prepared(Value::Object(_))) => {
                let expected = match mode {
                    Mode::Compare(Node::Prepared(Value::Object(members))) => Some(members),
                    _ => None,
                };
                let base = keys.len();
                while let Some(Key(key)) = map.next_key()? {
                    let mode = match expected {
                        Some(members) => Mode::Compare(Node::from(
                            members
                                .get(key.as_ref())
                                .ok_or_else(|| A::Error::custom("unexpected JSON key"))?,
                        )),
                        None => Mode::Validate,
                    };
                    keys.push(key);
                    map.next_value_seed(Scan {
                        mode,
                        remaining,
                        keys,
                    })?;
                }
                if expected.is_some_and(|members| members.len() != keys.len() - base) {
                    return Err(A::Error::custom("missing JSON key"));
                }
                keys[base..].sort_unstable();
                if keys[base..].windows(2).any(|pair| pair[0] == pair[1]) {
                    return Err(A::Error::custom("duplicate JSON key"));
                }
                keys.truncate(base);
                Ok(Node::Consumed)
            }
            Mode::Index => {
                let mut members = Vec::new();
                while let Some(Key(key)) = map.next_key()? {
                    let value = map.next_value_seed(Scan {
                        mode: Mode::Index,
                        remaining,
                        keys,
                    })?;
                    members.push((key, value));
                }
                members.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                if members.windows(2).any(|pair| pair[0].0 == pair[1].0) {
                    return Err(A::Error::custom("duplicate JSON key"));
                }
                Ok(Node::Object(members))
            }
            Mode::Compare(Node::Object(mut members)) => {
                let mut count = 0;
                while let Some(Key(key)) = map.next_key()? {
                    let index = members
                        .binary_search_by(|m| m.0.cmp(&key))
                        .map_err(|_| A::Error::custom("unexpected JSON key"))?;
                    let expected = std::mem::replace(&mut members[index].1, Node::Consumed);
                    if matches!(expected, Node::Consumed) {
                        return Err(A::Error::custom("duplicate JSON key"));
                    }
                    map.next_value_seed(Scan {
                        mode: Mode::Compare(expected),
                        remaining,
                        keys,
                    })?;
                    count += 1;
                }
                if count != members.len() {
                    return Err(A::Error::custom("missing JSON key"));
                }
                Ok(Node::Consumed)
            }
            Mode::Compare(_) => Err(A::Error::custom("different JSON type")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_agrees_with_strict_decoding_for_each_pair() {
        let samples: &[&[u8]] = &[
            br#"{"a":[null,true,false,-1,0,1.25,"hello"],"b":{"x":2}}"#,
            br#" { "b":{"x":2}, "\u0061":[null,true,false,-1,0,125e-2,"h\u0065llo"] } "#,
            br#"{"a":[null,true,false,-1,0,1.25,"hello"],"b":{}}"#,
            br#"{"a":[null,true,false,-1,0,1.25,"hello"],"a":{}}"#,
            br#"{"a":1,"\u0061":2}"#,
            br#"{"a":1,"b":1}"#,
            br#"{"a":1,"a":1}"#,
            b"[1,2]",
            b"[2,1]",
            b"[1]",
            b"[]",
            b"[1.0]",
            b"[1e0]",
            b"[-0]",
            b"[0.0]",
            b"[18446744073709551615]",
            b"[9007199254740993.0]",
            b"[9007199254740992.0]",
            b"[1] 0",
            b"[1,]",
            b"{",
            b"{}",
            b"{\"a\":null}",
            b"{\"a\":[]}",
            b"[\"\xff\"]",
            br#"[{"a":1},{"a":1}]"#,
            br#"[{"a":1},{"a":1,"a":1}]"#,
        ];
        for source in samples {
            for target in samples {
                let expected = crate::parse::parse_logical(source)
                    .zip(crate::parse::parse_logical(target))
                    .is_some_and(|(a, b)| a == b);
                assert_eq!(
                    proves_equal(source, target, 100),
                    expected,
                    "{source:?} vs {target:?}"
                );
                if let Some(value) = crate::parse::parse_logical(source) {
                    assert_eq!(
                        matches_prepared(&value, target, 100),
                        expected,
                        "{source:?} vs {target:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn respects_container_and_resource_limits() {
        assert!(!proves_equal(b"1", b"1", 1));
        for target in [b"[{},1]".as_slice(), b" [ {}, 1 ]"] {
            assert!(proves_equal(b"[{},1]", target, 3));
            assert!(!proves_equal(b"[{},1]", target, 2));
        }
        let deep = format!("{}{}", "[".repeat(128), "]".repeat(128));
        assert!(!proves_equal(deep.as_bytes(), deep.as_bytes(), 256));
    }
}
