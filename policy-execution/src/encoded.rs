//! Pure typed-codec comparison shared by Replay and evidence preflight.
use crate::{ExecutionContext, comparison as json};
use anyhow::{Context, Result, ensure};
use std::sync::Arc;
use traffic_contract::{codec::Codec, rule::ValueRule};
use traffic_contract::{
    codec::{CodecPlan, DecodedValue},
    compare::{AnchorClocks, Comparison, Field},
};
pub mod prepared;

pub fn merged_codec<R: ValueRule + ?Sized>(
    context: &ExecutionContext<'_>,
    rules: &[&R],
) -> Result<Codec> {
    if let [rule] = rules {
        return Ok(rule.binding().codec.clone());
    }
    // The group cache is independent of selection order. Give registered
    // providers the same deterministic input order on a cold cache too.
    let mut selected = rules.iter().map(|rule| rule.binding()).collect::<Vec<_>>();
    selected.sort_unstable_by_key(|binding| binding.id);
    let declarations = selected
        .iter()
        .map(|binding| binding.codec)
        .collect::<Vec<_>>();
    Codec::merged(&declarations, context.codecs)
}

/// Common carriers reuse their load-time plan without cloning PB schemas.
/// Different overlapping PB declarations merge once for the selected group.
pub fn prepared_codec<R: ValueRule + ?Sized>(
    context: &ExecutionContext<'_>,
    rules: &[&R],
) -> Result<Arc<CodecPlan>> {
    prepared::codec(context, rules)
}

pub fn compare<R: ValueRule + ?Sized>(
    context: &ExecutionContext<'_>,
    source: &[u8],
    target: &[u8],
    rules: &[&R],
    clocks: AnchorClocks,
) -> Result<Comparison> {
    let codec = prepared_codec(context, rules)?;
    let source = codec.decode(source)?;
    let target = codec.decode(target)?;
    compare_decoded(context, &source, &target, rules, clocks)
}

/// Reuse immutable decoded evidence, while evaluating permissions, conditions
/// and independently supplied clocks afresh for this comparison.
pub fn compare_decoded<R: ValueRule + ?Sized>(
    context: &ExecutionContext<'_>,
    source: &DecodedValue,
    target: &DecodedValue,
    rules: &[&R],
    clocks: AnchorClocks,
) -> Result<Comparison> {
    compare_decoded_with_time_copies(context, source, target, rules, clocks, &[])
}

pub fn compare_decoded_with_time_copies<R: ValueRule + ?Sized>(
    context: &ExecutionContext<'_>,
    source: &DecodedValue,
    target: &DecodedValue,
    rules: &[&R],
    clocks: AnchorClocks,
    copies: &[&dyn json::ValueCopyProof],
) -> Result<Comparison> {
    ensure!(
        source.view().kind() == target.view().kind(),
        "compared values use different payload codecs"
    );
    let fields = rules
        .iter()
        .flat_map(|rule| {
            rule.binding()
                .fields
                .iter()
                .map(move |(pointer, contract)| Field {
                    rule_id: rule.binding().id,
                    pointer,
                    contract,
                })
        })
        .collect::<Vec<_>>();
    let source_view =
        source.logical_comparison_view(&comparison_paths(source.view().logical(), rules)?);
    if std::ptr::eq(source, target) {
        return Ok(json::compare_values(
            context,
            (source, &source_view),
            source.logical_value_ref(&source_view),
            &fields,
            &[],
            clocks,
            copies,
        ));
    }
    let target_view =
        target.logical_comparison_view(&comparison_paths(target.view().logical(), rules)?);
    Ok(json::compare_values(
        context,
        (source, &source_view),
        target.logical_value_ref(&target_view),
        &fields,
        &[],
        clocks,
        copies,
    ))
}

/// Retain native PB wire identity for every inactive field. The actual field
/// permission is still evaluated against immutable Source by the comparator.
pub fn comparison_paths<R: ValueRule + ?Sized>(
    root: &serde_json::Value,
    rules: &[&R],
) -> Result<Vec<String>> {
    let mut paths = Vec::new();
    for rule in rules {
        for (pointer, contract) in rule.binding().fields {
            if let traffic_contract::rule::FieldContract::Conditional { when, .. } = contract {
                for selected in super::delivery::select(pointer, root)? {
                    if when.active(root, &selected)? {
                        paths.push(selected);
                    }
                }
            } else {
                paths.push(pointer.clone());
            }
        }
    }
    Ok(paths)
}

pub fn merge_codec(context: &ExecutionContext<'_>, codec: &mut Codec, next: &Codec) -> Result<()> {
    *codec = Codec::merged(&[codec, next], context.codecs)?;
    Ok(())
}
