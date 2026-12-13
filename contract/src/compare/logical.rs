//! Pair logical values with their compatibility projection for comparison.
use std::borrow::Cow;

use super::*;

pub struct LogicalProjection<'a> {
    logical: &'a traffic_value::Value,
    json: Cow<'a, Value>,
}

impl<'a> LogicalProjection<'a> {
    pub fn new(logical: &'a traffic_value::Value) -> serde_json::Result<Self> {
        Ok(Self {
            logical,
            json: Cow::Owned(crate::codec::project_value(logical)?),
        })
    }

    pub(crate) fn borrowed(logical: &'a traffic_value::Value, json: &'a Value) -> Self {
        Self {
            logical,
            json: Cow::Borrowed(json),
        }
    }

    pub fn logical(&self) -> &traffic_value::Value {
        self.logical
    }

    pub fn json(&self) -> &Value {
        &self.json
    }
}

/// A comparison input that can reuse the compatibility tree for its logical value.
#[derive(Clone, Copy)]
pub struct LogicalValueRef<'a> {
    logical: &'a traffic_value::Value,
    json: Option<&'a Value>,
    references: Option<&'a crate::identity::SessionReferences>,
}

impl<'a> LogicalValueRef<'a> {
    pub(crate) fn projected(logical: &'a traffic_value::Value, json: &'a Value) -> Self {
        Self {
            logical,
            json: Some(json),
            references: None,
        }
    }

    /// Use only Session bindings already committed before this comparison.
    pub fn with_references(
        mut self,
        references: Option<&'a crate::identity::SessionReferences>,
    ) -> Self {
        self.references = references;
        self
    }

    pub fn logical(self) -> &'a traffic_value::Value {
        self.logical
    }
}

impl<'a> From<&'a traffic_value::Value> for LogicalValueRef<'a> {
    fn from(logical: &'a traffic_value::Value) -> Self {
        Self {
            logical,
            json: None,
            references: None,
        }
    }
}

#[allow(clippy::too_many_arguments)] // Logical documents retain native verifiers and authenticated copy capabilities.
pub fn compare_logical_all(
    source: &traffic_value::Value,
    target: &traffic_value::Value,
    fields: &[Field<'_>],
    native: &[NativeField<'_>],
    verified: &[VerifiedField<'_>],
    clocks: AnchorClocks,
    copies: &[&dyn ValueCopyProof],
    metadata: &dyn RuleMetadata,
) -> Comparison {
    let Ok(source) = LogicalProjection::new(source) else {
        return invalid_projection();
    };
    compare_projected_logical_all(
        &source, target, fields, native, verified, clocks, copies, metadata,
    )
}

/// Compare with the projections already associated with the logical inputs.
#[allow(clippy::too_many_arguments)]
pub fn compare_projected_logical_all<'a>(
    source: &LogicalProjection<'_>,
    target: impl Into<LogicalValueRef<'a>>,
    fields: &[Field<'_>],
    native: &[NativeField<'_>],
    verified: &[VerifiedField<'_>],
    clocks: AnchorClocks,
    copies: &[&dyn ValueCopyProof],
    metadata: &dyn RuleMetadata,
) -> Comparison {
    let target = target.into();
    let projected;
    let target_json = if let Some(json) = target.json {
        json
    } else if std::ptr::eq(source.logical, target.logical) {
        source.json()
    } else {
        let Ok(json) = crate::codec::project_value(target.logical) else {
            return invalid_projection();
        };
        projected = json;
        &projected
    };
    compare_inputs(
        source.json(),
        target_json,
        fields,
        native,
        verified,
        clocks,
        copies,
        metadata,
        Some((source.logical, target.logical)),
        target.references,
        None,
    )
}

fn invalid_projection() -> Comparison {
    Comparison {
        differences: vec![difference(
            "",
            "logical values cannot enter the compatibility projection",
        )],
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use traffic_value::Value as LogicalValue;

    #[test]
    fn decoded_document_reuses_its_compatibility_projection() {
        use crate::codec::{Codec, CodecView};

        let decoded = CodecView::decode(
            &Codec::Json,
            br#"{"array":[1,2,3]}"#,
            traffic_extensions::codecs(),
        )
        .unwrap();
        let projected = decoded.projection();
        assert!(std::ptr::eq(projected.json(), &decoded.logical));
        assert!(std::ptr::eq(projected.logical(), decoded.value()));
        let target = decoded.logical_value_ref(decoded.value());
        assert!(std::ptr::eq(target.json.unwrap(), &decoded.logical));

        let mut adjusted = decoded.value().clone();
        *adjusted.pointer_mut("/array").unwrap() = LogicalValue::Null;
        let target = decoded.logical_value_ref(&adjusted);
        assert!(target.json.is_none());
        let compared = compare_projected_logical_all(
            &projected,
            target,
            &[],
            &[],
            &[],
            AnchorClocks::default(),
            &[],
            &ExplicitRules,
        );
        assert_eq!(compared.differences[0].pointer, "/array");
    }

    #[test]
    fn projected_comparison_still_distinguishes_bytes_from_projected_arrays() {
        let mut source: LogicalValue = serde_json::from_value(json!({"a/~":[null]})).unwrap();
        *source.pointer_mut("/a~1~0/0").unwrap() = LogicalValue::Bytes(vec![1, 2]);
        let projection = LogicalProjection::new(&source).unwrap();
        let target = serde_json::from_value(projection.json().clone()).unwrap();
        let compared = compare_projected_logical_all(
            &projection,
            &target,
            &[],
            &[],
            &[],
            AnchorClocks::default(),
            &[],
            &ExplicitRules,
        );
        assert_eq!(compared.differences.len(), 1);
        assert_eq!(compared.differences[0].pointer, "/a~1~0/0");
    }

    #[test]
    fn large_byte_value_compares_as_one_node_with_exact_content() {
        let source = LogicalValue::Bytes(vec![255; 223_704]);
        let projection = LogicalProjection::new(&source).unwrap();
        let compare = |target: &LogicalValue| {
            compare_projected_logical_all(
                &projection,
                target,
                &[],
                &[],
                &[],
                AnchorClocks::default(),
                &[],
                &ExplicitRules,
            )
        };
        assert!(compare(&source).passed());
        assert!(compare(&source.clone()).passed());
        let mut changed = vec![255; 223_704];
        changed[223_703] = 254;
        let compared = compare(&LogicalValue::Bytes(changed));
        assert_eq!(
            compared.differences,
            [difference("", "unselected value or type changed")]
        );
    }
}
