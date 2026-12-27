use super::*;
use traffic_value::codec::{FieldSchema, ValueType};

fn field(path: &[u32], kind: ProtobufType, repeated: bool) -> ProtobufField {
    ProtobufField {
        field_path: path.to_vec(),
        field_type: kind,
        repeated,
    }
}

#[test]
fn scalar_elements_preserve_physical_position_and_reject_noncanonical_indices() {
    let declaration = ProtobufCodec {
        fields: BTreeMap::from([("/a~1b".into(), field(&[2, 9], ProtobufType::String, true))]),
    };
    let whole = declaration.bind_field("/a~1b").unwrap();
    assert_eq!(whole.position, "/2/9");
    assert_eq!(
        whole.schema,
        FieldSchema::Sequence(Box::new(FieldSchema::Typed(ValueType::String)))
    );
    for index in ["0", "10", "*"] {
        let bound = declaration.bind_field(&format!("/a~1b/{index}")).unwrap();
        assert_eq!(bound.position, format!("/2/9/{index}"));
        assert_eq!(bound.schema, FieldSchema::Typed(ValueType::String));
    }
    for index in ["", "00", "+0", "-1", "0/1", "18446744073709551616"] {
        assert!(declaration.bind_field(&format!("/a~1b/{index}")).is_err());
    }
}

#[test]
fn declared_message_descendants_require_a_compatible_repeated_scope() {
    let mut declaration = ProtobufCodec {
        fields: BTreeMap::from([
            ("/entries".into(), field(&[1], ProtobufType::Message, true)),
            (
                "/entries/*/n".into(),
                field(&[1, 2], ProtobufType::Uint32, false),
            ),
        ]),
    };
    assert!(declaration.layout().is_ok());
    assert!(declaration.bind_field("/entries/0").is_err());
    assert_eq!(
        declaration.bind_field("/entries/*/n").unwrap().position,
        "/1/2"
    );
    declaration.fields.get_mut("/entries").unwrap().repeated = false;
    assert!(declaration.layout().is_err());
    declaration.fields.remove("/entries");
    assert!(declaration.layout().is_err());
}
