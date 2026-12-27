//! Installed policy authoring, compilation and immutable signing-key contracts.
pub mod formats;
pub mod policy;
pub mod signing;
pub mod time_copies;

#[cfg(test)]
mod value_codec {
    pub fn protobuf(schema: crate::policy::ProtobufCodec) -> crate::policy::Codec {
        crate::policy::Codec::registered("protobuf", serde_json::to_value(schema).unwrap()).unwrap()
    }
}
