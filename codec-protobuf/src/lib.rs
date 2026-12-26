//! Typed Protobuf decoding and lossless wire reconstruction behind an open codec.
use std::{
    borrow::Cow,
    collections::BTreeMap,
    sync::{Arc, OnceLock},
};

use anyhow::{Result, ensure};
use traffic_value::{
    Value,
    codec::{CodecDescriptor, CodecProvider, Recognition, ValueCodec, ValueDocument},
};

pub use traffic_codec_protobuf_schema::{ProtobufCodec, ProtobufField, ProtobufType};
#[cfg(test)]
mod merge_tests;
mod wire_document;

use traffic_value::path::{escape, matches as pointer_matches};

pub const REMAINDER_KEY: &str = wire_document::INTERNAL_KEY;
pub struct ProtobufProvider;

impl CodecProvider for ProtobufProvider {
    fn uses_native_recognition_metadata(&self) -> bool {
        // Protobuf recognition uses its explicit top-level schema declaration.
        false
    }

    fn descriptor(&self) -> CodecDescriptor {
        CodecDescriptor {
            id: "protobuf",
            version: 1,
        }
    }

    fn recognize(&self, _source: &[u8], metadata: &Value) -> Result<Recognition> {
        Ok(match metadata.pointer("/protobuf") {
            Some(configuration) => Recognition::Recognized {
                confidence: 200,
                configuration: configuration.clone(),
            },
            None => Recognition::Candidate {
                reason: "typed Protobuf interpretation requires field bindings".into(),
            },
        })
    }

    fn prepare(&self, configuration: &Value) -> Result<Arc<dyn ValueCodec>> {
        let configuration: ProtobufCodec =
            serde_json::from_value(serde_json::to_value(configuration)?)?;
        Ok(Arc::new(Prepared {
            schema: wire_document::schema(&configuration)?,
        }))
    }

    fn merge(&self, configurations: &[&Value]) -> Result<Value> {
        use std::collections::btree_map::Entry;
        ensure!(!configurations.is_empty(), "Protobuf merge has no schemas");
        let mut merged = ProtobufCodec {
            fields: BTreeMap::new(),
        };
        for configuration in configurations {
            let next: ProtobufCodec = serde_json::from_value(serde_json::to_value(configuration)?)?;
            for (path, field) in next.fields {
                match merged.fields.entry(path) {
                    Entry::Occupied(entry) => ensure!(
                        entry.get() == &field,
                        "selected rules disagree on a typed Protobuf field"
                    ),
                    Entry::Vacant(entry) => {
                        entry.insert(field);
                        merged.check_binding_limit()?;
                    }
                }
            }
        }
        // Only the union has all parent declarations. The checked layout detects
        // wire aliases and invalid nesting, and is reused by prepare on this thread.
        wire_document::schema(&merged)?;
        Ok(serde_json::from_value(serde_json::to_value(merged)?)?)
    }
}

struct Prepared {
    schema: Arc<wire_document::Schema>,
}

impl ValueCodec for Prepared {
    fn accepts_response_envelope(&self, name: &str) -> bool {
        // The Simple tag is not a valid leading Protobuf field.
        name == "simple_byte_array"
    }

    fn bind_field(&self, path: &str) -> Result<traffic_value::codec::FieldBinding> {
        self.schema.bind_field(path)
    }

    fn decode(&self, bytes: &[u8]) -> Result<Arc<dyn ValueDocument>> {
        ensure!(
            bytes.len() <= traffic_value::MAX_VALUE_BYTES,
            "Protobuf payload exceeds 64 MiB"
        );
        let (wire, logical) = self.schema.decode(bytes)?;
        Ok(Arc::new(Document {
            wire,
            value: serde_json::from_value(logical)?,
            original: bytes.to_vec(),
            positions: OnceLock::new(),
        }))
    }
}

struct Document {
    wire: wire_document::Document,
    value: Value,
    original: Vec<u8>,
    positions: OnceLock<BTreeMap<String, String>>,
}

impl ValueDocument for Document {
    fn value(&self) -> &Value {
        &self.value
    }
    fn original_bytes(&self) -> &[u8] {
        &self.original
    }

    fn retains_unselected_encoding(&self) -> bool {
        true
    }

    fn comparison_view<'a>(&'a self, selected: &[String]) -> Cow<'a, Value> {
        if selected.is_empty() {
            return Cow::Borrowed(&self.value);
        }
        let mut logical =
            serde_json::to_value(&self.value).expect("decoded Protobuf is serializable");
        wire_document::prepare_comparison(&mut logical, "", selected, false);
        Cow::Owned(
            serde_json::from_value(logical).expect("decoded Protobuf retains its value categories"),
        )
    }

    fn positional_comparison_view<'a>(&'a self, _: &[String]) -> Cow<'a, Value> {
        let mut logical =
            serde_json::to_value(&self.value).expect("decoded Protobuf is serializable");
        wire_document::prepare_comparison(&mut logical, "", &[], true);
        Cow::Owned(
            serde_json::from_value(logical).expect("decoded Protobuf retains its value categories"),
        )
    }

    fn position_path(&self, pointer: &str) -> Option<&str> {
        self.positions
            .get_or_init(|| self.wire.positions())
            .get(pointer)
            .map(String::as_str)
    }

    fn encode(&self, logical: &Value, allowed: &[String]) -> Result<Vec<u8>> {
        traffic_value::validate_patch(&self.value, logical, allowed)?;
        validate_remainders(&self.value, logical)?;
        if logical == &self.value {
            return Ok(self.original.clone());
        }
        let output = self.wire.encode(&serde_json::to_value(logical)?)?;
        ensure!(
            output.len() <= traffic_value::MAX_VALUE_BYTES,
            "derived Protobuf exceeds 64 MiB"
        );
        Ok(output)
    }
}

fn validate_remainders(before: &Value, after: &Value) -> Result<()> {
    match (before, after) {
        (Value::Object(before), Value::Object(after)) => {
            ensure!(
                before.get(REMAINDER_KEY) == after.get(REMAINDER_KEY),
                "delivery changes the Protobuf remainder"
            );
            for (key, value) in before {
                if key != REMAINDER_KEY {
                    validate_remainders(value, &after[key])?;
                }
            }
        }
        (Value::Array(before), Value::Array(after)) => {
            for (before, after) in before.iter().zip(after) {
                validate_remainders(before, after)?;
            }
        }
        _ => {}
    }
    Ok(())
}
