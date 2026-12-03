//! Compare Protobuf envelopes and report strict field differences.
use std::collections::BTreeSet;

use anyhow::{Result, bail, ensure};
use traffic_policy_schema::response::ProtobufFieldPath;

use super::{
    binary_body::BodyEnvelope,
    model::{ProtobufBodyDifference, ProtobufBodyDifferenceKind},
};

const MAX_NESTING_DEPTH: usize = 32;
const MAX_FIELDS: usize = 1_000_000;

mod envelope;
#[cfg(test)]
mod tests;
mod wire;

pub use envelope::payload_pair;
use envelope::{parse_bodies, resolve_body};
use wire::parse_fields;

#[derive(Debug)]
struct Field<'a> {
    number: u32,
    wire_type: u8,
    raw: &'a [u8],
    payload: Option<&'a [u8]>,
}

pub fn is_protobuf_body(body: &[u8]) -> bool {
    resolve_body(body).is_ok()
}

pub(crate) fn compare(
    expected: &[u8],
    actual: &[u8],
) -> Result<(BodyEnvelope, bool, Vec<ProtobufBodyDifference>)> {
    let (envelope, expected, actual) = parse_bodies(expected, actual)?;
    let mut differences = Vec::new();
    collect_residual_differences(expected, actual, &[], 0, &mut differences);
    differences.sort_unstable();
    differences.dedup();
    Ok((envelope, expected == actual, differences))
}

fn collect_residual_differences(
    expected: &[u8],
    actual: &[u8],
    prefix: &[u32],
    depth: usize,
    differences: &mut Vec<ProtobufBodyDifference>,
) {
    if expected == actual || depth >= MAX_NESTING_DEPTH {
        return;
    }
    let (Ok(expected_fields), Ok(actual_fields)) = (parse_fields(expected), parse_fields(actual))
    else {
        push_difference(
            prefix,
            ProtobufBodyDifferenceKind::ValueMismatch,
            differences,
        );
        return;
    };
    let numbers = expected_fields
        .iter()
        .map(|field| field.number)
        .chain(actual_fields.iter().map(|field| field.number))
        .collect::<BTreeSet<_>>();
    for number in numbers {
        let expected_group = expected_fields
            .iter()
            .filter(|field| field.number == number)
            .collect::<Vec<_>>();
        let actual_group = actual_fields
            .iter()
            .filter(|field| field.number == number)
            .collect::<Vec<_>>();
        let mut path = prefix.to_vec();
        path.push(number);
        if expected_group.len() != actual_group.len() {
            push_difference(
                &path,
                ProtobufBodyDifferenceKind::OccurrenceCountMismatch,
                differences,
            );
            continue;
        }
        if expected_group
            .iter()
            .map(|field| field.wire_type)
            .ne(actual_group.iter().map(|field| field.wire_type))
        {
            push_difference(
                &path,
                ProtobufBodyDifferenceKind::WireTypeMismatch,
                differences,
            );
            continue;
        }
        let expected_payloads = expected_group
            .iter()
            .filter_map(|field| field.payload)
            .collect::<Vec<_>>();
        let actual_payloads = actual_group
            .iter()
            .filter_map(|field| field.payload)
            .collect::<Vec<_>>();
        if expected_payloads.len() == expected_group.len() {
            let before = differences.len();
            for (expected, actual) in expected_payloads.into_iter().zip(actual_payloads) {
                collect_residual_differences(expected, actual, &path, depth + 1, differences);
            }
            if differences.len() == before
                && expected_group
                    .iter()
                    .zip(&actual_group)
                    .any(|(expected, actual)| expected.raw != actual.raw)
            {
                push_difference(
                    &path,
                    ProtobufBodyDifferenceKind::ValueMismatch,
                    differences,
                );
            }
        } else if expected_group
            .iter()
            .zip(&actual_group)
            .any(|(expected, actual)| expected.raw != actual.raw)
        {
            push_difference(
                &path,
                ProtobufBodyDifferenceKind::ValueMismatch,
                differences,
            );
        }
    }
}

fn push_difference(
    path: &[u32],
    kind: ProtobufBodyDifferenceKind,
    differences: &mut Vec<ProtobufBodyDifference>,
) {
    if path.is_empty() {
        return;
    }
    let field_path = ProtobufFieldPath(path.to_vec());
    differences.push(ProtobufBodyDifference {
        display_path: field_path.display_path(),
        field_path,
        kind,
    });
}
