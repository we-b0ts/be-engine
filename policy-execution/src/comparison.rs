//! Strict comparison consumes the caller's rule metadata and authenticated copy proofs.
use crate::ExecutionContext;
use serde_json::Value;
pub use traffic_contract::compare::{
    AnchorClocks, Comparison, Field, ValueCopyProof, VerifiedField,
};
pub use traffic_contract::comparison::Difference;
use traffic_contract::{codec::DecodedValue, compare::LogicalValueRef};

pub(crate) fn compare_values(
    context: &ExecutionContext<'_>,
    (document, source): (&DecodedValue, &traffic_value::Value),
    target: LogicalValueRef<'_>,
    fields: &[Field<'_>],
    verified: &[VerifiedField<'_>],
    clocks: AnchorClocks,
    copies: &[&dyn ValueCopyProof],
) -> Comparison {
    // Codecs may mask unselected fields. Only the original view has the
    // compatibility projection that was produced during decoding.
    if std::ptr::eq(document.value(), source) {
        return traffic_contract::compare::compare_projected_logical_all(
            &document.projection(),
            target,
            fields,
            &[],
            verified,
            clocks,
            copies,
            context.metadata,
        );
    }
    traffic_contract::compare::compare_logical_all(
        source,
        target.logical(),
        fields,
        &[],
        verified,
        clocks,
        copies,
        context.metadata,
    )
}

pub(crate) fn compare_with_verified_time_copies(
    context: &ExecutionContext<'_>,
    source: &Value,
    target: &Value,
    fields: &[Field<'_>],
    verified: &[VerifiedField<'_>],
    clocks: AnchorClocks,
    copies: &[&dyn ValueCopyProof],
) -> Comparison {
    traffic_contract::compare::compare_all(
        source,
        target,
        fields,
        &[],
        verified,
        clocks,
        copies,
        context.metadata,
    )
}
