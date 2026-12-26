//! Repeated messages preserve logical aliases, wire positions and untouched fields.
use super::schema;
use crate::{ProtobufCodec, ProtobufField, ProtobufType};

fn fixture(count: u8) -> (ProtobufCodec, Vec<u8>) {
    let codec = ProtobufCodec {
        fields: [
            ("/a~1b", vec![1], ProtobufType::Message),
            ("/a~1b/*/part/~0scores", vec![1, 2], ProtobufType::Uint32),
        ]
        .into_iter()
        .map(|(alias, field_path, field_type)| {
            (
                alias.to_owned(),
                ProtobufField {
                    field_path,
                    field_type,
                    repeated: true,
                },
            )
        })
        .collect(),
    };
    let mut bytes = Vec::new();
    for index in 0..count {
        // An unselected child field precedes 32 packed values.
        bytes.extend_from_slice(&[10, 36, 24, index, 18, 32]);
        bytes.extend(1..=32);
    }
    (codec, bytes)
}

#[test]
fn escaped_aliases_and_repeated_occurrences_roundtrip_one_edited_scalar() {
    let (codec, mut bytes) = fixture(3);
    let prepared = schema(&codec).unwrap();
    let (document, mut value) = prepared.decode(&bytes).unwrap();
    assert_eq!(document.encode(&value).unwrap(), bytes);
    assert_eq!(
        document.positions()["/a~1b/1/part/~0scores/17"],
        "/1[1]/2[17]"
    );
    let scalar = value.pointer_mut("/a~1b/1/part/~0scores/17").unwrap();
    assert_eq!(*scalar, 18);
    *scalar = 83.into();
    bytes[38 + 6 + 17] = 83;
    assert_eq!(document.encode(&value).unwrap(), bytes);
}

#[test]
#[ignore = "manual release measurement of repeated Protobuf field projection"]
fn repeated_projection_benchmark() {
    use std::{hint::black_box, time::Instant};
    let (codec, bytes) = fixture(128);
    let prepared = schema(&codec).unwrap();
    let (document, value) = prepared.decode(&bytes).unwrap();
    assert_eq!(document.encode(&value).unwrap(), bytes);
    drop((document, value));
    let rounds = 40;
    let mut samples = [0; 7];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..rounds {
            black_box(prepared.decode(black_box(&bytes)).unwrap());
        }
        *sample = start.elapsed().as_micros() / rounds;
    }
    samples.sort_unstable();
    eprintln!(
        "128 messages, 4096 values, median {} us per projection, samples {samples:?}",
        samples[3]
    );
}
