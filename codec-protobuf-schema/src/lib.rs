//! Typed Protobuf declarations and the mapping between logical and physical fields.
//! Byte decoding, wire preservation and provider installation live in the codec.
mod layout;
pub use layout::{BoundField, FieldLayout};
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtobufCodec {
    pub fields: BTreeMap<String, ProtobufField>,
}

impl ProtobufCodec {
    pub fn bind_field(&self, path: &str) -> anyhow::Result<traffic_value::codec::FieldBinding> {
        use std::fmt::Write;
        use traffic_value::codec::{FieldBinding, FieldSchema, ValueType};

        let (field, element) = self.resolve_field(path).ok_or_else(|| {
            anyhow::anyhow!("Protobuf contract {path:?} requires an explicit typed field binding")
        })?;
        let scalar = FieldSchema::Typed(match field.field_type {
            ProtobufType::String => ValueType::String,
            ProtobufType::Message => ValueType::Object,
            ProtobufType::Bytes => ValueType::Bytes,
            ProtobufType::Bool => ValueType::Boolean,
            ProtobufType::Enum => ValueType::Enumeration,
            _ => ValueType::Number,
        });
        let schema = if field.repeated && element.is_none() {
            FieldSchema::Sequence(Box::new(scalar))
        } else {
            scalar
        };
        let mut position = String::new();
        for number in &field.field_path {
            write!(position, "/{number}")?;
        }
        // Elements of repeated scalars are addressable even without their
        // own declaration. Keep the element separate from nested field numbers.
        if let Some(index) = element {
            write!(position, "/{index}")?;
        }
        Ok(FieldBinding { schema, position })
    }

    /// Immediate elements of repeated scalars retain their declared wire type.
    /// Message descendants require their own declared aliases.
    fn resolve_field<'a, 'b>(
        &'a self,
        path: &'b str,
    ) -> Option<(&'a ProtobufField, Option<&'b str>)> {
        if let Some(field) = self.fields.get(path) {
            return Some((field, None));
        }
        let (parent, element) = path.rsplit_once('/')?;
        let indexed = !element.starts_with('+')
            && (element.len() == 1 || !element.starts_with('0'))
            && element.parse::<usize>().is_ok();
        if element != "*" && !indexed {
            return None;
        }
        let field = self.fields.get(parent)?;
        (field.repeated && field.field_type != ProtobufType::Message)
            .then_some((field, Some(element)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtobufField {
    pub field_path: Vec<u32>,
    pub field_type: ProtobufType,
    #[serde(default)]
    pub repeated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtobufType {
    String,
    Message,
    Bytes,
    Int32,
    Int64,
    Uint32,
    Uint64,
    Sint32,
    Sint64,
    Fixed32,
    Fixed64,
    Sfixed32,
    Sfixed64,
    Bool,
    Enum,
    Float,
    Double,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ProtobufRepeatedElementType {
    String,
    Message,
    Int32,
    Int64,
    Uint32,
    Uint64,
    Sint32,
    Sint64,
    Bool,
    Enum,
    Fixed32,
    Sfixed32,
    Float,
    Fixed64,
    Sfixed64,
    Double,
}

impl From<ProtobufRepeatedElementType> for crate::ProtobufType {
    fn from(value: ProtobufRepeatedElementType) -> Self {
        use crate::ProtobufType as P;
        match value {
            ProtobufRepeatedElementType::String => P::String,
            ProtobufRepeatedElementType::Message => P::Message,
            ProtobufRepeatedElementType::Int32 => P::Int32,
            ProtobufRepeatedElementType::Int64 => P::Int64,
            ProtobufRepeatedElementType::Uint32 => P::Uint32,
            ProtobufRepeatedElementType::Uint64 => P::Uint64,
            ProtobufRepeatedElementType::Sint32 => P::Sint32,
            ProtobufRepeatedElementType::Sint64 => P::Sint64,
            ProtobufRepeatedElementType::Fixed32 => P::Fixed32,
            ProtobufRepeatedElementType::Fixed64 => P::Fixed64,
            ProtobufRepeatedElementType::Sfixed32 => P::Sfixed32,
            ProtobufRepeatedElementType::Sfixed64 => P::Sfixed64,
            ProtobufRepeatedElementType::Bool => P::Bool,
            ProtobufRepeatedElementType::Enum => P::Enum,
            ProtobufRepeatedElementType::Float => P::Float,
            ProtobufRepeatedElementType::Double => P::Double,
        }
    }
}
