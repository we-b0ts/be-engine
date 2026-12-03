//! One rule executor for values located by any registered dependency protocol.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use traffic_contract::{
    codec::{Codec, CodecPlan, DecodedDocument},
    compare::{self, AnchorClocks, Comparison, Field, LogicalProjection, RuleMetadata},
    comparison::Difference,
    rule::FieldContract,
};
use traffic_protocol::message::{
    ProjectedMessage, ProjectedValue, ProtocolMessage, ScalarEncoding,
};
use traffic_value::codec::CodecRegistry;

use crate::host::NativeRequestFallback;

mod cache_key;
mod delivery;
mod request_headers;
pub use delivery::{
    PrefetchedMessage, PreparedDeliveryGuard, PreparedDocumentDelivery, RenderedMessage,
    StoredValue,
};
pub use request_headers::RequestIntegrity;
mod registry;
pub use registry::{BindingRegistry, MessageSide};

#[derive(Debug, Clone)]
pub struct ValueRule {
    pub id: String,
    pub contract: FieldContract,
}

/// One semantic rule may have several native bindings and content strategies.
#[derive(Clone)]
pub struct RuleBinding {
    pub rule: Arc<ValueRule>,
    pub selector: Value,
    pub codec: Codec,
    pub pointer: String,
}

/// Prepared content rules operate on decoded documents from every native carrier.
pub trait DocumentPolicy: Send + Sync {
    fn prepare_delivery(
        &self,
        _source: &Value,
    ) -> Result<Option<Box<dyn PreparedDocumentDelivery>>> {
        Ok(None)
    }

    fn paths(&self, source: &traffic_value::Value) -> Result<Vec<String>>;
    /// Retain recognized documents whose unselected values may use built-in comparison.
    fn may_compare_unclaimed(&self) -> bool {
        false
    }
    fn infers_positional_identities(&self) -> bool {
        false
    }
    fn infers_positional_identities_at(&self, _source: &traffic_value::Value) -> bool {
        self.infers_positional_identities()
    }

    fn authenticated_paths(
        &self,
        _source: &traffic_value::Value,
        _target: &traffic_value::Value,
        _clocks: AnchorClocks,
    ) -> Vec<String> {
        Vec::new()
    }

    fn prepare_source(&self, source: &traffic_value::Value) -> Result<DocumentPolicyPreparation> {
        Ok(DocumentPolicyPreparation {
            paths: self.paths(source)?,
            comparison: None,
        })
    }
    fn prepare_projected_source(
        &self,
        source: &LogicalProjection<'_>,
    ) -> Result<DocumentPolicyPreparation> {
        self.prepare_source(source.logical())
    }
    /// Both views of a JSON document expose the same concrete field paths.
    fn prepare_json_source(
        &self,
        source: &LogicalProjection<'_>,
    ) -> Result<DocumentPolicyPreparation> {
        self.prepare_projected_source(source)
    }
    fn compare(
        &self,
        source: &traffic_value::Value,
        target: &traffic_value::Value,
        fields: &[Field<'_>],
        clocks: AnchorClocks,
    ) -> Result<Comparison>;
    fn compare_projected(
        &self,
        source: &LogicalProjection<'_>,
        target: &traffic_value::Value,
        fields: &[Field<'_>],
        clocks: AnchorClocks,
    ) -> Result<Comparison> {
        self.compare(source.logical(), target, fields, clocks)
    }
}

pub struct DocumentPolicyPreparation {
    pub paths: Vec<String>,
    pub comparison: Option<Box<dyn PreparedDocumentComparison>>,
}

/// Immutable Source rule selection. The caller still supplies live clocks and
/// the current Target value to evaluate the selected contracts.
pub trait PreparedDocumentComparison: Send + Sync {
    fn applies_at(&self, clocks: AnchorClocks) -> bool;

    /// All selected comparison rules are independent of the live Target clocks.
    fn clock_independent(&self) -> bool {
        false
    }

    fn prepare_delivery(
        &self,
        source: &Value,
        policy: &dyn DocumentPolicy,
    ) -> Result<Option<Box<dyn PreparedDocumentDelivery>>> {
        policy.prepare_delivery(source)
    }

    fn compare(
        &self,
        source: &traffic_value::Value,
        target: &traffic_value::Value,
        fields: &[Field<'_>],
        clocks: AnchorClocks,
    ) -> Result<Comparison>;
    fn compare_projected(
        &self,
        source: &LogicalProjection<'_>,
        target: &traffic_value::Value,
        fields: &[Field<'_>],
        clocks: AnchorClocks,
    ) -> Result<Comparison> {
        self.compare(source.logical(), target, fields, clocks)
    }
    fn retained_bytes(&self) -> usize;
}

struct FieldBinding {
    rule: Arc<ValueRule>,
    pointer: String,
}

struct BoundValue {
    codec: Codec,
    scalar_encoding: ScalarEncoding,
    plan: CodecPlan,
    source: DecodedDocument,
    fields: Vec<FieldBinding>,
    pointers: Vec<String>,
    prepared_comparison: Option<Box<dyn PreparedDocumentComparison>>,
    prepared_delivery: Option<Box<dyn PreparedDocumentDelivery>>,
    compare_unclaimed_only: bool,
    document_slot: bool,
}

/// Prepared once per immutable Source message. Each attempted candidate keeps
/// its own comparison proposals until request admission commits them.
pub struct PreparedMessage {
    position_kind: &'static str,
    position_operation: String,
    position_context: String,
    review_positions: BTreeMap<String, String>,
    projection: ProjectedMessage,
    values: BTreeMap<String, BoundValue>,
    policy: Option<Arc<dyn DocumentPolicy>>,
    response_time_rebases: Option<Box<BTreeSet<String>>>,
    request_fallback: Option<Box<dyn NativeRequestFallback>>,
    request_value_alignment: Option<RequestValueAlignment>,
    cache_key: Option<Box<cache_key::PreparedKey>>,
    deferred_headers: Option<Box<request_headers::DeferredHeaders>>,
}

type RequestValueAlignment = fn(&ProjectedMessage, &mut ProjectedMessage) -> Option<Comparison>;

fn json_heap_bytes(value: &Value) -> usize {
    match value {
        Value::String(text) => text.capacity(),
        Value::Array(items) => {
            items.capacity() * std::mem::size_of::<Value>()
                + items.iter().map(json_heap_bytes).sum::<usize>()
        }
        Value::Object(fields) => fields
            .iter()
            .map(|(name, value)| 128 + name.capacity() + json_heap_bytes(value))
            .sum(),
        _ => 0,
    }
}

impl std::fmt::Debug for PreparedMessage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedMessage")
            .field("values", &self.projection.values.len())
            .field("bound_values", &self.values.len())
            .finish()
    }
}

impl PreparedMessage {
    pub fn with_position_scope(mut self, operation: &str, context: String) -> Self {
        self.position_operation = operation.into();
        self.position_context = context;
        self
    }

    pub fn with_request_fallback(mut self, fallback: impl NativeRequestFallback + 'static) -> Self {
        self.request_fallback = Some(Box::new(fallback));
        self
    }

    pub fn with_request_value_alignment(mut self, align: RequestValueAlignment) -> Self {
        self.request_value_alignment = Some(align);
        self
    }

    pub fn with_deferred_request_headers(
        mut self,
        omit_headers: fn(&Value) -> Option<Value>,
        header_name: fn(&str) -> Option<String>,
    ) -> Self {
        self.deferred_headers =
            request_headers::DeferredHeaders::new(self.structure(), omit_headers, header_name)
                .map(Box::new);
        self
    }

    pub fn with_request_location_alignment(
        mut self,
        align: fn(&ProjectedMessage, &mut ProjectedMessage),
    ) -> Self {
        if let Some(headers) = &mut self.deferred_headers {
            headers.align = Some(align);
        }
        self
    }

    pub fn with_request_integrity(
        mut self,
        integrity: fn(&ProjectedMessage) -> RequestIntegrity,
    ) -> Self {
        if let Some(headers) = &mut self.deferred_headers {
            headers.source_integrity = integrity(&self.projection);
            headers.integrity = Some(integrity);
        }
        self
    }

    pub fn uses_deferred_request_matching(&self) -> bool {
        self.deferred_headers.is_some()
    }

    pub fn indexed_structure(&self) -> &Value {
        self.deferred_headers
            .as_ref()
            .map_or_else(|| self.structure(), |headers| &headers.shape)
    }

    pub fn allows_deferred_structure(&self, actual: &Value) -> bool {
        self.deferred_headers
            .as_ref()
            .is_some_and(|headers| headers.matches(actual))
    }

    pub fn allows_deferred_alternative(
        &self,
        source: &ProjectedMessage,
        actual: &ProjectedMessage,
    ) -> bool {
        self.deferred_headers
            .as_ref()
            .is_some_and(|headers| headers.same_values_except_headers(source, actual))
    }

    pub fn with_cache_key(
        mut self,
        message: &dyn ProtocolMessage,
        endpoint: &traffic_protocol::connection::Endpoint,
    ) -> Result<Self> {
        if let Some(slot) = message.cache_key_slot()?
            && !self.has_value_rules(&slot.location)
        {
            ensure!(
                self.projection.values.contains_key(&slot.location),
                "cache key slot is absent from the projected request"
            );
            self.cache_key = Some(Box::new(cache_key::PreparedKey::new(slot, endpoint)?));
        }
        Ok(self)
    }

    pub fn structure(&self) -> &Value {
        &self.projection.structure
    }

    pub fn excludes_cache_key(&self, key: &[u8]) -> bool {
        self.cache_key
            .as_ref()
            .is_some_and(|matcher| matcher.excludes(&self.projection, key))
    }

    pub fn projection(&self) -> &ProjectedMessage {
        &self.projection
    }

    pub fn has_value_rules(&self, location: &str) -> bool {
        self.values.contains_key(location)
    }

    pub fn has_bound_values(&self) -> bool {
        !self.values.is_empty()
    }

    pub fn compile(
        native: &dyn ProtocolMessage,
        bindings: &[RuleBinding],
        codecs: &CodecRegistry,
    ) -> Result<Self> {
        Self::compile_with_policy(native, bindings, None, codecs)
    }

    pub fn compile_with_policy(
        native: &dyn ProtocolMessage,
        bindings: &[RuleBinding],
        policy: Option<Arc<dyn DocumentPolicy>>,
        codecs: &CodecRegistry,
    ) -> Result<Self> {
        let projection = native.project()?;
        let document_slots = if policy.is_some() {
            native
                .document_slots()?
                .map(|slots| slots.into_iter().collect::<std::collections::BTreeSet<_>>())
        } else {
            None
        };
        let document_slot = |location: &str| {
            document_slots
                .as_ref()
                .is_none_or(|slots| slots.contains(location))
        };
        let mut values = BTreeMap::<String, BoundValue>::new();
        let mut rules = BTreeMap::<&str, &FieldContract>::new();
        for binding in bindings {
            ensure!(!binding.rule.id.is_empty(), "value rule identity is empty");
            traffic_contract::path::validate_pointer(&binding.pointer, true)?;
            if let Some(contract) = rules.insert(&binding.rule.id, &binding.rule.contract) {
                ensure!(
                    contract == &binding.rule.contract,
                    "one value rule has conflicting semantics"
                );
            }
            for location in native.locate(&binding.selector)? {
                let bytes = projection
                    .values
                    .get(&location)
                    .context("native rule binding refers to an absent value")?;
                if !values.contains_key(&location) {
                    let plan = CodecPlan::compile(&binding.codec, codecs)?;
                    let source = decode(&plan, &binding.codec, bytes)?;
                    values.insert(
                        location.clone(),
                        BoundValue {
                            codec: binding.codec.clone(),
                            scalar_encoding: bytes.scalar_encoding,
                            plan,
                            source,
                            fields: Vec::new(),
                            pointers: Vec::new(),
                            prepared_comparison: None,
                            prepared_delivery: None,
                            compare_unclaimed_only: false,
                            document_slot: document_slot(&location),
                        },
                    );
                }
                let value = values.get_mut(&location).expect("bound value was prepared");
                ensure!(
                    value.codec == binding.codec,
                    "one physical value has conflicting content codecs"
                );
                value.fields.push(FieldBinding {
                    rule: binding.rule.clone(),
                    pointer: binding.pointer.clone(),
                });
                value.pointers.push(binding.pointer.clone());
            }
        }
        if let Some(policy) = &policy {
            let mut recognition_metadata = None;
            for (location, value) in &projection.values {
                if !document_slot(location) || values.contains_key(location) {
                    continue;
                }
                let metadata: &mut traffic_value::Value = match &mut recognition_metadata {
                    Some(metadata) => metadata,
                    slot => slot.insert(serde_json::from_value(serde_json::json!({
                        "native":{"location":null,"structure":projection.structure},
                    }))?),
                };
                *metadata
                    .pointer_mut("/native/location")
                    .expect("recognition metadata contains a native location") =
                    traffic_value::Value::String(location.clone());
                let Some((mut plan, decoded)) =
                    CodecPlan::try_recognize_source(&value.bytes, metadata, codecs)?
                else {
                    continue;
                };
                let mut codec = plan.declaration()?;
                // Opaque payloads already compare byte-for-byte in the native
                // slot. Implicit document rules only need typed content.
                if codec.id() == "bytes" {
                    continue;
                }
                let source = match decoded {
                    Some(decoded)
                        if codec == Codec::Scalar
                            && value.scalar_encoding == ScalarEncoding::Utf8
                            && decoded.logical.is_number()
                            && policy.paths(decoded.value())?.iter().any(String::is_empty) =>
                    {
                        // Decimal native text is an epoch only at a recognized clock position.
                        // Its JSON scalar codec preserves the unquoted native wire spelling.
                        codec = Codec::Json;
                        plan = CodecPlan::compile(&codec, codecs)?;
                        decoded
                    }
                    Some(decoded)
                        if codec != Codec::Scalar
                            || value.scalar_encoding != ScalarEncoding::Utf8 =>
                    {
                        decoded
                    }
                    _ => decode(&plan, &codec, value)?,
                };
                let prepared = prepare_document(policy.as_ref(), &codec, &source)?;
                let positional = policy.infers_positional_identities_at(source.value())
                    && !matches!(source.value(), traffic_value::Value::Bytes(_));
                let compare_unclaimed_only = prepared.paths.is_empty() && !positional;
                let compare_unclaimed = policy.may_compare_unclaimed()
                    && matches!(
                        source.value(),
                        traffic_value::Value::Array(_) | traffic_value::Value::Object(_)
                    );
                if compare_unclaimed_only && !compare_unclaimed {
                    continue;
                }
                values.insert(
                    location.clone(),
                    BoundValue {
                        codec,
                        scalar_encoding: value.scalar_encoding,
                        plan,
                        source,
                        fields: Vec::new(),
                        pointers: prepared.paths,
                        prepared_comparison: prepared.comparison,
                        prepared_delivery: None,
                        compare_unclaimed_only,
                        document_slot: true,
                    },
                );
            }
            for value in values
                .values_mut()
                .filter(|value| value.document_slot && !value.fields.is_empty())
            {
                let prepared = prepare_document(policy.as_ref(), &value.codec, &value.source)?;
                value.pointers.extend(prepared.paths);
                value.prepared_comparison = prepared.comparison;
            }
        }
        let position_context = if values.is_empty()
            || !policy
                .as_ref()
                .is_some_and(|policy| policy.infers_positional_identities())
        {
            String::new()
        } else {
            native.position_context(&projection)?
        };
        let review_positions = if values.is_empty() {
            BTreeMap::new()
        } else {
            native.review_positions()
        };
        Ok(Self {
            position_kind: native.position_kind(),
            position_operation: native.position_operation().to_ascii_uppercase(),
            position_context,
            review_positions,
            projection,
            values,
            policy,
            response_time_rebases: None,
            request_fallback: None,
            request_value_alignment: None,
            cache_key: None,
            deferred_headers: None,
        })
    }

    pub fn compare(
        &self,
        actual: &dyn ProtocolMessage,
        clocks: AnchorClocks,
        metadata: &dyn RuleMetadata,
    ) -> Result<Comparison> {
        let mut actual = actual.project()?;
        let alignment = self
            .request_value_alignment
            .and_then(|align| align(&self.projection, &mut actual));
        if let Some(align) = self
            .deferred_headers
            .as_ref()
            .and_then(|headers| headers.align)
        {
            align(&self.projection, &mut actual);
        }
        let mut comparison = self.compare_projection(&actual, clocks, metadata, &BTreeMap::new());
        if let Some(mut alignment) = alignment {
            alignment.scope_identity_positions(&[&self.position_context]);
            comparison.merge_and_validate(alignment);
        }
        Ok(comparison)
    }

    pub fn compare_source(&self, clocks: AnchorClocks, metadata: &dyn RuleMetadata) -> Comparison {
        self.compare_projection(&self.projection, clocks, metadata, &BTreeMap::new())
    }

    /// Estimate retained Source preparation for codecs with a known layout.
    /// Include projected values whose bytes can be independent of the encoder.
    pub fn prefetch_retained_bytes(&self) -> Option<usize> {
        let mut bytes = std::mem::size_of::<Self>()
            + json_heap_bytes(&self.projection.structure)
            + self.position_operation.capacity()
            + self.position_context.capacity();
        bytes += self
            .cache_key
            .as_deref()
            .map_or(0, cache_key::PreparedKey::retained_bytes);
        for (location, value) in &self.projection.values {
            bytes += 128 + location.capacity() + value.retained_bytes();
        }
        for (location, position) in &self.review_positions {
            bytes += 128 + location.capacity() + position.capacity();
        }
        for (location, bound) in &self.values {
            if !matches!(bound.codec.id(), "json" | "scalar") {
                return None;
            }
            // The JSON codec retains its logical tree and the projected JSON
            // tree, alongside the original wire bytes.
            bytes += 128
                + location.capacity()
                + bound.source.original_bytes().len()
                + 2 * json_heap_bytes(&bound.source.logical)
                + bound.fields.capacity() * std::mem::size_of::<FieldBinding>()
                + bound
                    .fields
                    .iter()
                    .map(|field| field.pointer.capacity())
                    .sum::<usize>()
                + bound.pointers.capacity() * std::mem::size_of::<String>()
                + bound.pointers.iter().map(String::capacity).sum::<usize>()
                + bound
                    .prepared_comparison
                    .as_ref()
                    .map_or(0, |prepared| prepared.retained_bytes())
                + bound
                    .prepared_delivery
                    .as_ref()
                    .map_or(0, |prepared| prepared.retained_bytes());
        }
        Some(bytes)
    }

    fn compare_projection(
        &self,
        actual: &ProjectedMessage,
        clocks: AnchorClocks,
        metadata: &dyn RuleMetadata,
        delivered_by_protocol: &BTreeMap<String, StoredValue>,
    ) -> Comparison {
        let mut result = Comparison::default();
        if self.projection.structure != actual.structure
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
        if let Some(location) = self.deferred_headers.as_ref().and_then(|headers| {
            headers.changed_protected_location(&self.projection, actual, &integrity)
        }) {
            result.differences.push(difference(
                location,
                "request integrity requires an unchanged wire value",
            ));
            return result;
        }
        if !self.projection.values.keys().eq(actual.values.keys())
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
        for (location, source) in &self.projection.values {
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
            let Some(target) = actual.values.get(location) else {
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
            let decoded_target;
            let target = if source.bytes == target.bytes {
                &bound.source
            } else {
                match decode(&bound.plan, &bound.codec, target) {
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
            let target = target.logical_positional_view(paths, positional);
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
                            Some(prepared) => {
                                prepared.compare_projected(&projection, &target, &fields, clocks)
                            }
                            None => policy.compare_projected(&projection, &target, &fields, clocks),
                        },
                        None => policy.compare(&source, &target, &fields, clocks),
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
                        &target,
                        &fields,
                        &[],
                        &[],
                        clocks,
                        &[],
                        metadata,
                    ),
                    None => compare::compare_logical_all(
                        &source,
                        &target,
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

    /// Derived delivery changes pass the same codec's selected-path guard. The
    /// native encoder receives every other physical value with its original bytes.
    pub fn render_values(
        &self,
        updates: &BTreeMap<String, Value>,
        clocks: AnchorClocks,
        metadata: &dyn RuleMetadata,
    ) -> Result<BTreeMap<String, bytes::Bytes>> {
        let (rendered, _) = self.render_projection(updates, clocks, metadata, &BTreeMap::new())?;
        Ok(rendered
            .values
            .into_iter()
            .map(|(location, value)| (location, value.bytes))
            .collect())
    }

    fn render_projection<'a>(
        &self,
        updates: impl IntoIterator<Item = (&'a String, &'a Value)>,
        clocks: AnchorClocks,
        metadata: &dyn RuleMetadata,
        delivered_by_protocol: &BTreeMap<String, StoredValue>,
    ) -> Result<(ProjectedMessage, Comparison)> {
        let mut values = self.projection.values.clone();
        for (location, value) in delivered_by_protocol {
            values
                .get_mut(location)
                .with_context(|| {
                    format!(
                        "native write {} has no Source response value slot",
                        value.write_index
                    )
                })?
                .bytes = value.bytes.clone();
        }
        for (location, logical) in updates {
            let bound = self
                .values
                .get(location)
                .context("delivery changes an unbound physical value")?;
            if bound.codec == Codec::Json
                && !delivered_by_protocol.contains_key(location)
                && bound.source.view().logical() == logical
            {
                continue;
            }
            let encoded = bound.source.encode(logical, &bound.pointers)?;
            let bytes =
                if bound.codec == Codec::Scalar && bound.scalar_encoding == ScalarEncoding::Utf8 {
                    bytes::Bytes::from(serde_json::from_slice::<String>(&encoded)?)
                } else {
                    bytes::Bytes::from(encoded)
                };
            values.insert(
                location.clone(),
                match bound.scalar_encoding {
                    ScalarEncoding::Utf8 => ProjectedValue::bytes(bytes),
                    ScalarEncoding::Json => ProjectedValue::json(bytes),
                },
            );
        }
        let rendered = ProjectedMessage {
            structure: self.projection.structure.clone(),
            values,
        };
        let comparison =
            self.compare_projection(&rendered, clocks, metadata, delivered_by_protocol);
        ensure!(
            comparison.passed(),
            "derived native values violate their field contracts"
        );
        Ok((rendered, comparison))
    }
}

fn prepare_document(
    policy: &dyn DocumentPolicy,
    codec: &Codec,
    source: &DecodedDocument,
) -> Result<DocumentPolicyPreparation> {
    let projected = source.projection();
    if *codec == Codec::Json {
        policy.prepare_json_source(&projected)
    } else {
        policy.prepare_projected_source(&projected)
    }
}

fn decode(plan: &CodecPlan, codec: &Codec, value: &ProjectedValue) -> Result<DecodedDocument> {
    if *codec == Codec::Scalar && value.scalar_encoding == ScalarEncoding::Utf8 {
        let scalar = std::str::from_utf8(&value.bytes).context("native scalar is not UTF-8")?;
        plan.decode(&serde_json::to_vec(scalar)?)
    } else {
        plan.decode(&value.bytes)
    }
}

fn difference(location: &str, reason: &str) -> Difference {
    Difference {
        pointer: location.into(),
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests;
