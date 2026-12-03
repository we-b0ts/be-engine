use super::*;

fn body(payload: &[u8]) -> Vec<u8> {
    let mut wire = vec![3, 0, 0, 0, u8::try_from(payload.len()).unwrap()];
    wire.extend_from_slice(payload);
    wire
}

#[test]
fn preserves_repeated_field_order_and_reports_the_field() {
    let source = [0x08, 1, 0x08, 2];
    let target = [0x08, 2, 0x08, 1];
    for (source, target) in [
        (source.to_vec(), target.to_vec()),
        (body(&source), body(&target)),
    ] {
        assert!(compare(&source, &source).unwrap().1);
        let (_, matched, differences) = compare(&source, &target).unwrap();
        assert!(!matched);
        assert_eq!(differences[0].field_path, ProtobufFieldPath(vec![1]));
        assert_eq!(
            differences[0].kind,
            ProtobufBodyDifferenceKind::ValueMismatch
        );
    }
}

#[test]
fn distinguishes_missing_occurrences_and_wire_types() {
    let source = [0x08, 1, 0x08, 2];
    let (_, _, missing) = compare(&source, &[0x08, 1]).unwrap();
    assert_eq!(
        missing[0].kind,
        ProtobufBodyDifferenceKind::OccurrenceCountMismatch
    );

    let (_, _, changed_type) = compare(&[0x08, 1], &[0x0a, 1, b'a']).unwrap();
    assert_eq!(
        changed_type[0].kind,
        ProtobufBodyDifferenceKind::WireTypeMismatch
    );
}

#[test]
fn rejects_malformed_messages_and_envelope_changes() {
    let raw = [0x08, 1];
    assert!(!is_protobuf_body(&[0x0a, 8, b'a']));
    assert!(compare(&body(&raw), &raw).is_err());
}
