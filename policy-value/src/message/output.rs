//! Assemble native output from immutable Source slots. Only the owner of a
//! selected slot can supply an edit. Collect its evidence at the point of use.
use super::{comparison::ValueMode, *};

impl BoundValue {
    pub(super) fn encode_output(&self, logical: &Value) -> Result<ProjectedValue> {
        self.encode_selected(logical, &self.pointers)
    }

    fn encode_selected(&self, logical: &Value, paths: &[String]) -> Result<ProjectedValue> {
        let encoded = self.source.encode(logical, paths)?;
        let bytes = if self.codec == Codec::Scalar && self.scalar_encoding == ScalarEncoding::Utf8 {
            bytes::Bytes::from(serde_json::from_slice::<String>(&encoded)?)
        } else {
            bytes::Bytes::from(encoded)
        };
        Ok(match self.scalar_encoding {
            ScalarEncoding::Utf8 => ProjectedValue::bytes(bytes),
            ScalarEncoding::Json => ProjectedValue::json(bytes),
        })
    }
}

impl PreparedMessage {
    /// The native envelope and all unbound bytes come directly from the
    /// recorded projection. Never treat a generated response as another
    /// incoming Target message.
    pub(super) fn output_values<'a>(
        &'a self,
        clocks: AnchorClocks,
        metadata: &dyn RuleMetadata,
        stored: &BTreeMap<String, StoredValue>,
        mut generate: impl FnMut(
            &'a String,
            &'a BoundValue,
        ) -> Result<(Cow<'a, Value>, Option<Comparison>)>,
    ) -> Result<RenderedMessage> {
        let mut output = self.unchanged_delivery(Comparison::default());
        for (location, value) in stored {
            *output.values.get_mut(location).with_context(|| {
                format!(
                    "native write {} has no Source response value slot",
                    value.write_index
                )
            })? = value.bytes.clone();
        }
        for (location, bound) in &self.values {
            let original = &self.projection.values[location];
            let wire;
            let stored_value = stored.get(location);
            let (target, checked) = if let Some(value) = stored_value {
                // The write was checked at admission. Explicit response rules
                // still constrain the retained bytes, except rebased clocks.
                if bound
                    .fields
                    .iter()
                    .all(|f| self.rebases_response_time(&f.rule.id))
                {
                    continue;
                }
                wire = {
                    let mut slot = original.clone();
                    slot.bytes = value.bytes.clone();
                    slot
                };
                (&wire, None)
            } else {
                let (mut document, checked) = generate(location, bound)?;
                let references = self.deliver_references(bound, &mut document)?;
                let checked = if references.is_empty() { checked } else { None };
                if bound.codec == Codec::Json
                    && (std::ptr::eq(bound.source.view().logical(), document.as_ref())
                        || bound.source.view().logical() == document.as_ref())
                {
                    (original, checked)
                } else {
                    let paths = if references.is_empty() {
                        Cow::Borrowed(bound.pointers.as_slice())
                    } else {
                        Cow::Owned(bound.pointers.iter().cloned().chain(references).collect())
                    };
                    wire = bound.encode_selected(&document, &paths)?;
                    output.values.insert(location.clone(), wire.bytes.clone());
                    (&wire, checked)
                }
            };
            let mut evidence = match checked {
                Some(evidence) => evidence,
                None => self.compare_bound(
                    bound,
                    &original.bytes,
                    target,
                    clocks,
                    metadata,
                    ValueMode {
                        stored: stored_value.is_some(),
                        check_references: false,
                        exact_value: false,
                        unchanged_source_coverage: self.unchanged_delivery_coverage,
                    },
                )?,
            };
            ensure!(
                evidence.passed()
                    && (!bound.compare_unclaimed_only
                        || original.bytes == target.bytes
                        || [crate::auth::RULE_ID, crate::auth::SIGV4_RULE_ID]
                            .iter()
                            .any(|rule| evidence.evaluated.contains(*rule))),
                "derived native values violate their field contracts at {location}"
            );
            self.scope_comparison(location, bound, &mut evidence);
            output.comparison.merge_and_validate(evidence);
            ensure!(
                output.comparison.passed(),
                "derived native values violate their field contracts at {location}"
            );
        }
        Ok(output)
    }
}
