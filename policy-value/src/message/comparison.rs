//! Compare native message values with the selected content policies.

use super::*;

impl PreparedMessage {
    pub(super) fn compare_projection(
        &self,
        actual: &ProjectedMessage,
        clocks: AnchorClocks,
        metadata: &dyn RuleMetadata,
        delivered_by_protocol: &BTreeMap<String, StoredValue>,
        unchanged_source_coverage: bool,
    ) -> Comparison {
        let mut result = Comparison::default();
        let same_projection = std::ptr::eq(actual, &self.projection);
        if !same_projection
            && self.projection.structure != actual.structure
            && !self.allows_deferred_structure(&actual.structure)
        {
            result
                .differences
                .push(difference("", "native message structure changed"));
            return result;
        }
        let mut deferred = BTreeSet::new();
        let integrity = self
            .deferred_headers
            .as_ref()
            .map_or_else(RequestIntegrity::default, |headers| {
                headers.target_integrity(actual)
            });
        if !same_projection
            && let Some(location) = self.deferred_headers.as_ref().and_then(|headers| {
                headers.changed_protected_location(&self.projection, actual, &integrity)
            })
        {
            result.differences.push(difference(
                location,
                "request integrity requires an unchanged wire value",
            ));
            return result;
        }
        if !same_projection
            && !self.projection.values.keys().eq(actual.values.keys())
            && self.deferred_headers.as_ref().is_none_or(|headers| {
                !headers.presence(&self.projection, actual, &mut deferred, &integrity)
            })
        {
            result.differences.push(difference(
                "",
                "native value presence or multiplicity changed",
            ));
            return result;
        }
        if let Some(key) = &self.cache_key {
            result = key.compare(self.position_kind, &self.projection, actual);
            if !result.passed() {
                return result;
            }
        }
        let mut unmatched = Vec::new();
        let mut projected = self.projection.values.iter();
        let mut bound_locations = self.values.keys();
        // The unchanged Source already establishes response shape and every
        // unbound slot. Only bound values can add inspection or observations.
        let relevant = std::iter::from_fn(|| {
            if same_projection {
                bound_locations.next().map(|location| {
                    self.projection
                        .values
                        .get_key_value(location)
                        .expect("prepared value belongs to its projection")
                })
            } else {
                projected.next()
            }
        });
        for (location, source) in relevant {
            if self
                .cache_key
                .as_ref()
                .is_some_and(|key| key.location() == location)
            {
                continue;
            }
            let stored = delivered_by_protocol.contains_key(location);
            let bound = self.values.get(location);
            let exact_value = self
                .deferred_headers
                .as_ref()
                .is_some_and(|headers| headers.protects_value(location, &integrity));
            if exact_value && bound.is_none_or(|value| value.fields.is_empty()) {
                continue;
            }
            if stored
                && bound.is_none_or(|value| {
                    value
                        .fields
                        .iter()
                        .all(|field| self.rebases_response_time(&field.rule.id))
                })
            {
                continue;
            }
            let target = if same_projection {
                Some(source)
            } else {
                actual.values.get(location)
            };
            let Some(target) = target else {
                continue;
            };
            if !deferred.is_empty()
                && self
                    .deferred_headers
                    .as_ref()
                    .and_then(|headers| headers.omit(location, &integrity))
                    .is_some_and(|name| deferred.contains(&name))
            {
                continue;
            }
            let defer = |deferred: &mut BTreeSet<String>| {
                self.deferred_headers
                    .as_ref()
                    .is_some_and(|headers| headers.record(deferred, location, &integrity))
            };
            if source.scalar_encoding != target.scalar_encoding {
                if !defer(&mut deferred) {
                    result
                        .differences
                        .push(difference(location, "native scalar representation changed"));
                }
                continue;
            }
            let Some(bound) = bound else {
                if !source.matches(target) {
                    if self.request_fallback.is_some() {
                        unmatched.push(location.as_str());
                    } else if !defer(&mut deferred) {
                        result
                            .differences
                            .push(difference(location, "unselected native value changed"));
                    }
                }
                continue;
            };
            let unchanged = source.bytes == target.bytes;
            let decoded_target;
            let target = if unchanged {
                &bound.source
            } else {
                let decoded = decode(&bound.plan, &bound.codec, target).or_else(|error| {
                    if !stored
                        && !exact_value
                        && let Some(decoded) = decode_native_epoch_alternate(bound, target, clocks)
                    {
                        return Ok(decoded);
                    }
                    Err(error)
                });
                match decoded {
                    Ok(target) => {
                        decoded_target = target;
                        &decoded_target
                    }
                    Err(_) => {
                        if !defer(&mut deferred) {
                            result.differences.push(difference(
                                location,
                                "Target value violates its content codec",
                            ));
                        }
                        continue;
                    }
                }
            };
            let additions = self
                .policy
                .as_ref()
                .filter(|_| {
                    !stored
                        && !exact_value
                        && bound.document_slot
                        && bound.source.retains_unselected_encoding()
                })
                .map(|policy| {
                    policy.authenticated_paths(bound.source.value(), target.value(), clocks)
                })
                .unwrap_or_default();
            let augmented;
            let paths = if additions.is_empty() {
                &bound.pointers
            } else {
                augmented = bound.pointers.iter().cloned().chain(additions).collect();
                &augmented
            };
            let positional = !stored
                && !exact_value
                && bound.document_slot
                && self.policy.as_ref().is_some_and(|policy| {
                    policy.infers_positional_identities_at(bound.source.value())
                });
            let source = bound.source.logical_positional_view(paths, positional);
            let target_view = target.logical_positional_view(paths, positional);
            let target = target.logical_value_ref(&target_view);
            let projection = std::ptr::eq(source.as_ref(), bound.source.value())
                .then(|| bound.source.projection());
            let fields = bound
                .fields
                .iter()
                .filter(|field| !stored || !self.rebases_response_time(&field.rule.id))
                .map(|field| Field {
                    rule_id: &field.rule.id,
                    pointer: &field.pointer,
                    contract: &field.rule.contract,
                })
                .collect::<Vec<_>>();
            let mut comparison = match &self.policy {
                Some(policy) if !stored && !exact_value && bound.document_slot => {
                    let comparison = match projection {
                        Some(projection) => match bound
                            .prepared_comparison
                            .as_ref()
                            .filter(|prepared| prepared.applies_at(clocks))
                        {
                            Some(prepared) if unchanged_source_coverage && unchanged => prepared
                                .compare_source_coverage(
                                    &projection,
                                    target.logical(),
                                    &fields,
                                    clocks,
                                ),
                            Some(prepared) => prepared.compare_projected_target(
                                &projection,
                                target,
                                &fields,
                                clocks,
                            ),
                            None => policy.compare_projected_target(
                                &projection,
                                target,
                                &fields,
                                clocks,
                            ),
                        },
                        None => policy.compare(&source, target.logical(), &fields, clocks),
                    };
                    match comparison {
                        Ok(comparison) => comparison,
                        Err(error) => {
                            if !defer(&mut deferred) {
                                result
                                    .differences
                                    .push(difference(location, &error.to_string()));
                            }
                            continue;
                        }
                    }
                }
                _ => match projection {
                    Some(projection) => compare::compare_projected_logical_all(
                        &projection,
                        target,
                        &fields,
                        &[],
                        &[],
                        clocks,
                        &[],
                        metadata,
                    ),
                    None => compare::compare_logical_all(
                        &source,
                        target.logical(),
                        &fields,
                        &[],
                        &[],
                        clocks,
                        &[],
                        metadata,
                    ),
                },
            };
            if bound.compare_unclaimed_only
                && comparison.passed()
                && ![crate::auth::RULE_ID, crate::auth::SIGV4_RULE_ID]
                    .iter()
                    .any(|rule| comparison.evaluated.contains(*rule))
                && self.projection.values[location].bytes != actual.values[location].bytes
            {
                if !defer(&mut deferred) {
                    result
                        .differences
                        .push(difference(location, "unselected native value changed"));
                }
                continue;
            }
            if !comparison.passed() && defer(&mut deferred) {
                continue;
            }
            comparison.scope_observations(location);
            comparison.scope_codec_positions(&bound.source);
            comparison.scope_identity_positions(&[
                self.position_kind,
                &self.position_operation,
                &self.position_context,
                location,
            ]);
            comparison
                .inferences
                .scope(Some(bound.codec.id()), Some(location), None);
            if let Some(position) = self.review_positions.get(location) {
                comparison.inferences.scope_root_review_position(position);
            }
            for difference in &mut comparison.differences {
                difference.pointer = format!("{location}{}", difference.pointer);
            }
            result.merge_and_validate(comparison);
        }
        if !unmatched.is_empty()
            && result.passed()
            && let Some(fallback) = &self.request_fallback
        {
            let compared = fallback.compare(&self.projection, actual, &mut unmatched, clocks);
            if let Some(headers) = &self.deferred_headers {
                unmatched.retain(|location| !headers.record(&mut deferred, location, &integrity));
            }
            if unmatched.is_empty() {
                let mut staged = result.clone();
                staged.merge_and_validate(compared);
                if staged.passed() {
                    result = staged;
                } else {
                    result.differences = staged.differences;
                }
            }
        }
        result.differences.extend(
            unmatched
                .into_iter()
                .map(|location| difference(location, "unselected native value changed")),
        );
        if result.passed() {
            result.deferred_http_request_headers.extend(deferred);
        }
        result
    }
}

fn decode_native_epoch_alternate(
    bound: &BoundValue,
    target: &ProjectedValue,
    clocks: AnchorClocks,
) -> Option<DecodedDocument> {
    if bound.codec != Codec::Json
        || bound.scalar_encoding != ScalarEncoding::Utf8
        || !bound.fields.is_empty()
        || !matches!(
            bound.source.value(),
            traffic_value::Value::Number(traffic_value::Number::Float(_))
        )
        || !bound.prepared_comparison.as_ref().is_some_and(|prepared| {
            prepared.applies_at(clocks) && prepared.compares_unix_seconds_at_root()
        })
    {
        return None;
    }
    let number = serde_json::from_slice::<serde_json::Number>(&target.bytes).ok()?;
    // Rust and the JSON formatter can choose different shortest spellings of
    // the same f64. Only a known native clock may use the alternate spelling.
    let native = number.as_f64()?.to_string();
    if !number.is_f64() || native.as_bytes() != target.bytes.as_ref() {
        return None;
    }
    bound.plan.decode(number.to_string().as_bytes()).ok()
}
