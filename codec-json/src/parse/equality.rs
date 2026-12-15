//! Compare JSON containers using a Source index and a streaming Target.
//! Only a confirmed difference carries a pointer. Invalid or unsupported
//! documents fall back to the owning codec.
use std::{borrow::Cow, fmt};

use serde::{
    Deserialize, Deserializer,
    de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor},
};
use traffic_value::{Number, Value, codec::WireComparison};

pub(crate) fn compare_prepared(source: &Value, target: &[u8], max_nodes: usize) -> WireComparison {
    if !matches!(source, Value::Object(_) | Value::Array(_)) {
        return WireComparison::Inconclusive;
    }
    compare_target(Node::from(source), target, max_nodes, false)
}

/// The caller may defer optional leaves. Continue past those candidates so
/// they never mask a hard mismatch. Only the response owner can accept them.
pub fn compare_containers(
    source: &[u8],
    target: &[u8],
    max_nodes: usize,
    defer_optional: bool,
) -> WireComparison {
    if !matches!(
        source.iter().find(|b| !b.is_ascii_whitespace()),
        Some(b'{' | b'[')
    ) {
        return WireComparison::Inconclusive;
    }
    let mut state = State::new(max_nodes, false);
    if source == target {
        return if scan(source, Mode::Validate, &mut state).is_some() {
            WireComparison::Equal
        } else {
            WireComparison::Inconclusive
        };
    }
    let Some(index) = scan(source, Mode::Index, &mut state) else {
        return WireComparison::Inconclusive;
    };
    compare_target(index, target, max_nodes, defer_optional)
}

fn compare_target<'a>(
    index: Node<'a>,
    target: &'a [u8],
    max_nodes: usize,
    defer_optional: bool,
) -> WireComparison {
    let mut state = State::new(max_nodes, defer_optional);
    if scan(target, Mode::Compare(index), &mut state).is_some() && !state.has_optional {
        WireComparison::Equal
    } else {
        state.result
    }
}

fn scan<'a>(bytes: &'a [u8], mode: Mode<'a>, state: &mut State<'a>) -> Option<Node<'a>> {
    if bytes.len() > crate::MAX_VALUE_BYTES {
        return None;
    }
    let mut reader = serde_json::Deserializer::from_slice(bytes);
    let node = Scan {
        mode,
        state,
        member: false,
    }
    .deserialize(&mut reader)
    .ok()?;
    reader.end().ok()?;
    // Never scan the unused Target suffix after a mismatch. Equality still
    // requires lossless numeric tokens, even when f64 values compare equal.
    super::numbers::preserves_decimal_tokens(bytes).then_some(node)
}

struct State<'a> {
    remaining: usize,
    keys: Vec<Cow<'a, str>>,
    result: WireComparison,
    defer_optional: bool,
    has_optional: bool,
}

impl State<'_> {
    fn new(remaining: usize, defer_optional: bool) -> Self {
        Self {
            remaining,
            keys: Vec::new(),
            result: WireComparison::Inconclusive,
            defer_optional,
            has_optional: false,
        }
    }

    fn mismatch<E: Error>(&mut self, reason: &'static str) -> E {
        self.result = WireComparison::Different {
            pointer: String::new(),
            reason,
        };
        E::custom(reason)
    }

    fn member_mismatch<E: Error>(&mut self, key: &str, reason: &'static str) -> E {
        let error = self.mismatch(reason);
        self.prepend(key);
        error
    }

    // Build a JSON Pointer while unwinding. Matching values allocate no path.
    fn prepend(&mut self, key: &str) {
        if let WireComparison::Different { pointer, .. } = &mut self.result {
            pointer.insert_str(0, &traffic_value::path::escape(key));
            pointer.insert(0, '/');
        }
    }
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
    Missing,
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
    state: &'s mut State<'a>,
    member: bool,
}

// Reject the first extra element without reading its contents.
struct Extra<'s, 'a>(&'s mut State<'a>, &'static str);

impl<'de> DeserializeSeed<'de> for Extra<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, _: D) -> Result<(), D::Error> {
        Err(self.0.mismatch(self.1))
    }
}

impl<'a> Scan<'_, 'a> {
    fn compare_array<'de, A: SeqAccess<'de>>(
        seq: &mut A,
        values: impl IntoIterator<Item = Node<'de>>,
        state: &mut State<'de>,
    ) -> Result<Node<'de>, A::Error> {
        for (index, value) in values.into_iter().enumerate() {
            if seq
                .next_element_seed(Scan {
                    mode: Mode::Compare(value),
                    state,
                    member: false,
                })
                .inspect_err(|_| state.prepend(&index.to_string()))?
                .is_none()
            {
                return Err(state.mismatch("array cardinality changed"));
            }
        }
        seq.next_element_seed(Extra(state, "array cardinality changed"))?;
        Ok(Node::Consumed)
    }

    fn scalar<E: Error>(self, value: Node<'a>) -> Result<Node<'a>, E> {
        match self.mode {
            Mode::Index => Ok(value),
            Mode::Compare(expected) if expected != value => {
                if self.state.defer_optional
                    && match (&expected, &value) {
                        (Node::Missing | Node::Null, Node::Text(v)) => v.is_empty(),
                        (Node::Text(v), Node::Null) => v.is_empty(),
                        (Node::Missing, Node::Null) => true,
                        (Node::Array(v), Node::Null) => self.member && v.is_empty(),
                        _ => false,
                    }
                {
                    self.state.has_optional = true;
                    Ok(Node::Consumed)
                } else {
                    Err(self.state.mismatch(expected.reason()))
                }
            }
            _ => Ok(Node::Consumed),
        }
    }
}

impl Node<'_> {
    fn optional_member(&self) -> bool {
        matches!(self, Self::Null | Self::Missing)
            || matches!(self, Self::Text(v) if v.is_empty())
            || matches!(self, Self::Array(v) if v.is_empty())
    }

    fn reason(&self) -> &'static str {
        if matches!(self, Self::Missing) {
            "unexpected field"
        } else {
            "value changed"
        }
    }
}

impl<'de> DeserializeSeed<'de> for Scan<'_, 'de> {
    type Value = Node<'de>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        if self.state.remaining == 0 {
            return Err(D::Error::custom("JSON comparison budget exceeded"));
        }
        self.state.remaining -= 1;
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
            Mode::Compare(Node::Missing | Node::Null)
                if self.state.defer_optional && v.is_empty() =>
            {
                self.state.has_optional = true;
                Ok(Node::Consumed)
            }
            Mode::Compare(expected) => Err(self.state.mismatch(expected.reason())),
        }
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let Self {
            mode,
            state,
            member,
        } = self;
        match mode {
            Mode::Compare(Node::Array(values)) => Self::compare_array(&mut seq, values, state),
            Mode::Compare(Node::Prepared(Value::Array(values))) => {
                Self::compare_array(&mut seq, values.iter().map(Node::from), state)
            }
            Mode::Compare(expected @ (Node::Null | Node::Missing))
                if member && state.defer_optional =>
            {
                seq.next_element_seed(Extra(state, expected.reason()))?;
                state.has_optional = true;
                Ok(Node::Consumed)
            }
            Mode::Compare(expected) => Err(state.mismatch(expected.reason())),
            Mode::Validate => {
                while seq
                    .next_element_seed(Scan {
                        mode: Mode::Validate,
                        state,
                        member: false,
                    })?
                    .is_some()
                {}
                Ok(Node::Consumed)
            }
            Mode::Index => {
                let mut values = Vec::new();
                while let Some(value) = seq.next_element_seed(Scan {
                    mode: Mode::Index,
                    state,
                    member: false,
                })? {
                    values.push(value);
                }
                Ok(Node::Array(values))
            }
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let Self { mode, state, .. } = self;
        match mode {
            Mode::Validate | Mode::Compare(Node::Prepared(Value::Object(_))) => {
                let expected = match mode {
                    Mode::Compare(Node::Prepared(Value::Object(members))) => Some(members),
                    _ => None,
                };
                let base = state.keys.len();
                while let Some(Key(key)) = map.next_key()? {
                    let mode = match expected {
                        Some(members) => {
                            let Some(value) = members.get(key.as_ref()) else {
                                return Err(state.member_mismatch(&key, "unexpected field"));
                            };
                            Mode::Compare(Node::from(value))
                        }
                        None => Mode::Validate,
                    };
                    map.next_value_seed(Scan {
                        mode,
                        state,
                        member: true,
                    })
                    .inspect_err(|_| state.prepend(&key))?;
                    state.keys.push(key);
                }
                state.keys[base..].sort_unstable();
                if state.keys[base..].windows(2).any(|pair| pair[0] == pair[1]) {
                    return Err(A::Error::custom("duplicate JSON key"));
                }
                if let Some(members) = expected
                    && members.len() != state.keys.len() - base
                    && let Some(key) = members.keys().find(|key| {
                        state.keys[base..]
                            .binary_search_by(|k| k.as_ref().cmp(key))
                            .is_err()
                    })
                {
                    return Err(state.member_mismatch(key, "field presence changed"));
                }
                state.keys.truncate(base);
                Ok(Node::Consumed)
            }
            Mode::Index => {
                let mut members = Vec::new();
                while let Some(Key(key)) = map.next_key()? {
                    let value = map.next_value_seed(Scan {
                        mode: Mode::Index,
                        state,
                        member: false,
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
                    let expected = match members.binary_search_by(|m| m.0.cmp(&key)) {
                        Ok(index) => {
                            count += 1;
                            std::mem::replace(&mut members[index].1, Node::Consumed)
                        }
                        Err(_) if state.defer_optional => Node::Missing,
                        Err(_) => {
                            return Err(state.member_mismatch(&key, "unexpected field"));
                        }
                    };
                    if matches!(expected, Node::Consumed) {
                        return Err(state.member_mismatch(&key, "duplicate JSON key"));
                    }
                    map.next_value_seed(Scan {
                        mode: Mode::Compare(expected),
                        state,
                        member: true,
                    })
                    .inspect_err(|_| state.prepend(&key))?;
                }
                if count != members.len() {
                    for (key, value) in members {
                        if matches!(value, Node::Consumed) {
                            continue;
                        }
                        if state.defer_optional && value.optional_member() {
                            state.has_optional = true;
                            continue;
                        }
                        return Err(state.member_mismatch(&key, "field presence changed"));
                    }
                }
                Ok(Node::Consumed)
            }
            Mode::Compare(expected) => Err(state.mismatch(expected.reason())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proves_equal(source: &[u8], target: &[u8], max_nodes: usize) -> bool {
        compare_containers(source, target, max_nodes, false) == WireComparison::Equal
    }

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
                        compare_prepared(&value, target, 100) == WireComparison::Equal,
                        expected,
                        "{source:?} vs {target:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn first_difference_stops_before_the_invalid_suffix() {
        let source = br#"{"items":[{"a/b~":1,"later":3}]}"#;
        // The incomplete suffix and lossy number would both invalidate a full scan.
        let target = br#"{"items":[{"a/b~":2,"later":9007199254740993.0,"tail":"#;
        let expected = WireComparison::Different {
            pointer: "/items/0/a~1b~0".into(),
            reason: "value changed",
        };
        assert_eq!(compare_containers(source, target, 100, true), expected);
        let prepared = crate::parse::parse_logical(source).unwrap();
        assert_eq!(compare_prepared(&prepared, target, 100), expected);
    }

    #[test]
    fn optional_candidates_neither_mask_a_failure_nor_prove_equality() {
        let source = br#"{"note":null,"missing":[],"items":[{"id":1}]}"#;
        for target in [
            br#"{"extra":null,"note":"","items":[{"id":2}]}"#.as_slice(),
            br#"{"extra":[],"note":[],"items":[{"id":2}]}"#,
            br#"{"extra":"","note":null,"items":[{"id":2}]}"#,
        ] {
            assert_eq!(
                compare_containers(source, target, 100, true),
                WireComparison::Different {
                    pointer: "/items/0/id".into(),
                    reason: "value changed",
                }
            );
            assert_eq!(
                compare_containers(source, target, 100, false),
                WireComparison::Different {
                    pointer: "/extra".into(),
                    reason: "unexpected field",
                }
            );
        }
        assert_eq!(
            compare_containers(source, br#"{"items":[{"id":1}]}"#, 100, true),
            WireComparison::Inconclusive
        );
    }

    #[test]
    fn shape_differences_identify_the_first_member_or_array() {
        for (source, target, path) in [
            (r#"{"a":null,"b":1}"#, "{}", "/b"),
            ("{}", r#"{"a":{"nested":5}}"#, "/a"),
            (r#"{"a":[]}"#, r#"{"a":[5]}"#, "/a"),
            (r#"{"a":[5]}"#, r#"{"a":[]}"#, "/a"),
            (r#"{"a":[null]}"#, r#"{"a":[[]]}"#, "/a/0"),
            (r#"{"a":1}"#, r#"{"a":1,"a":1}"#, "/a"),
        ] {
            let result = compare_containers(source.as_bytes(), target.as_bytes(), 100, true);
            assert!(
                matches!(&result, WireComparison::Different {pointer, ..} if pointer == path),
                "{result:?}"
            );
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
