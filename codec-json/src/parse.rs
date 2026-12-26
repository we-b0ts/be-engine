//! Strict JSON decoding: duplicate object members must not be silently discarded.
mod equality;
pub use equality::compare_containers;
pub(super) use equality::compare_prepared;
mod numbers;
use serde::{
    Deserializer,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};
use std::fmt;

struct Strict<const LIMITED: bool> {
    remaining: usize,
    exceeded: bool,
}

impl<'de, const LIMITED: bool> DeserializeSeed<'de> for &mut Strict<LIMITED> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, decoder: D) -> Result<Value, D::Error> {
        if LIMITED {
            if self.remaining == 0 {
                self.exceeded = true;
                return Err(de::Error::custom("JSON node limit exceeded"));
            }
            self.remaining -= 1;
        }
        decoder.deserialize_any(self)
    }
}

impl<'de, const LIMITED: bool> Visitor<'de> for &mut Strict<LIMITED> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("JSON without duplicate object keys")
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(v) = a.next_element_seed(&mut *self)? {
            values.push(v);
        }
        Ok(Value::Array(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some(k) = a.next_key::<String>()? {
            let v = a.next_value_seed(&mut *self)?;
            if values.insert(k, v).is_some() {
                return Err(de::Error::custom("duplicate JSON key"));
            }
        }
        Ok(Value::Object(values))
    }
}

impl<const LIMITED: bool> Strict<LIMITED> {
    fn decode(&mut self, bytes: &[u8], max_bytes: usize) -> Option<Value> {
        if bytes.len() > max_bytes || !numbers::preserves_decimal_tokens(bytes) {
            return None;
        }
        self.document(bytes).ok()
    }

    fn document(&mut self, bytes: &[u8]) -> serde_json::Result<Value> {
        let mut decoder = serde_json::Deserializer::from_slice(bytes);
        let value = self.deserialize(&mut decoder)?;
        decoder.end()?;
        Ok(value)
    }
}

/// Parse an engine-owned JSON envelope with Serde number semantics. Reject
/// duplicate fields at any depth. Payload size and exact decimal recognition
/// belong to the application codec entry points below.
pub fn parse_document(bytes: &[u8]) -> serde_json::Result<Value> {
    Strict::<false> {
        remaining: 0,
        exceeded: false,
    }
    .document(bytes)
}

pub fn parse(bytes: &[u8]) -> Option<Value> {
    parse_with_limit(bytes, crate::MAX_VALUE_BYTES)
}

pub fn parse_with_limit(bytes: &[u8], limit: usize) -> Option<Value> {
    Strict::<false> {
        remaining: 0,
        exceeded: false,
    }
    .decode(bytes, limit)
}

/// Stop constructing a comparison tree at the node budget. An unsupported
/// payload may fall back to another codec. Exceeding the budget is terminal.
pub fn parse_with_node_limit(bytes: &[u8], nodes: usize) -> anyhow::Result<Option<Value>> {
    let mut decoder = Strict::<true> {
        remaining: nodes,
        exceeded: false,
    };
    let value = decoder.decode(bytes, crate::MAX_VALUE_BYTES);
    anyhow::ensure!(
        !decoder.exceeded,
        "JSON comparison exceeds the limit of {nodes} nodes"
    );
    Ok(value)
}

pub(super) fn parse_logical(bytes: &[u8]) -> Option<traffic_value::Value> {
    // The logical value's visitor also rejects duplicate object members.
    decode(bytes, crate::MAX_VALUE_BYTES)
}

fn decode<T: de::DeserializeOwned>(bytes: &[u8], limit: usize) -> Option<T> {
    if bytes.len() > limit {
        return None;
    }
    if !numbers::preserves_decimal_tokens(bytes) {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_budget_counts_containers_and_values_and_keeps_strict_decoding() {
        let input = br#"{"a":[1,true,null],"b":{}}"#;
        assert_eq!(parse_with_node_limit(input, 6).unwrap(), parse(input));
        assert!(parse_with_node_limit(input, 5).is_err());
        assert!(parse_with_node_limit(b"{}", 0).is_err());
        for invalid in [
            &br#"{"a":1,"\u0061":1}"#[..],
            b"[1] false",
            b"[9007199254740993.0]",
            b"[1,]",
        ] {
            assert!(parse_with_node_limit(invalid, 6).unwrap().is_none());
            assert!(parse(invalid).is_none());
        }
    }

    #[test]
    fn direct_logical_decode_matches_the_serde_projection() {
        let bytes = br#"{"values":[-9223372036854775808,18446744073709551615,1.00,-0,-0.0,1e3,null,"\u0061"]}"#;
        let expected: traffic_value::Value = serde_json::from_value(parse(bytes).unwrap()).unwrap();
        let translated = parse_logical(bytes).unwrap();
        assert_eq!(translated, expected);
        for index in [3, 4] {
            let path = format!("/values/{index}");
            assert!(matches!(
                translated.pointer(&path),
                Some(traffic_value::Value::Number(traffic_value::Number::Float(value)))
                    if value.is_sign_negative()
            ));
        }
        assert!(parse_logical(br#"{"k":1,"\u006b":2}"#).is_none());
        assert!(parse_logical(b"9007199254740993.0").is_none());
    }
}
