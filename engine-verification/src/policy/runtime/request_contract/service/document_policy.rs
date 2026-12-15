//! Reuse immutable field applicability across Source and live document comparisons.
use std::{collections::BTreeSet, mem::size_of, sync::Arc};

use anyhow::{Result, ensure};
use traffic_contract::{
    compare::{AnchorClocks, Comparison, Field, LogicalProjection, LogicalValueRef},
    rule::{ClockScope, FieldContract, TimestampFormat},
};
use traffic_policy_value::{
    DocumentPolicy, DocumentPolicyPreparation, PreparedDocumentComparison,
    PreparedDocumentDelivery,
    fields::{FieldOrigin, MatchedFormatField, SelectedGlobalField},
    formats::{self, FormatChecks, FormatHost, sigv4_expiry},
};
use traffic_value::Value;

use super::RequestContracts;
use crate::value_contract::global;

mod delivery;
#[cfg(test)]
mod delivery_tests;
#[cfg(test)]
mod http_request_tests;
#[cfg(test)]
mod mysql_request_tests;
#[cfg(test)]
mod redis_request_tests;

pub(super) struct GlobalDocumentPolicy {
    owner: Arc<RequestContracts>,
    clocks: AnchorClocks,
    scalar_facts: std::sync::OnceLock<Value>,
    http_request: bool,
    time_precision_tolerance: bool,
    process_task: Option<uuid::Uuid>,
    bounds: Option<[chrono::NaiveDateTime; 2]>,
    sigv4_expiries: Vec<sigv4_expiry::Declaration>,
}

impl GlobalDocumentPolicy {
    pub(super) fn new(owner: RequestContracts, clocks: AnchorClocks) -> Self {
        Self {
            owner: Arc::new(owner),
            clocks,
            scalar_facts: Default::default(),
            http_request: false,
            time_precision_tolerance: false,
            process_task: None,
            bounds: None,
            sigv4_expiries: Vec::new(),
        }
    }

    pub(super) fn for_http_request(mut self) -> Self {
        self.http_request = true;
        self
    }

    pub(super) fn for_mysql(mut self, task: Option<uuid::Uuid>, sql: Option<&str>) -> Self {
        self.time_precision_tolerance = true;
        self.process_task = task;
        self.bounds = task.and(sql).and_then(super::super::sql_times::bounds);
        self
    }

    pub(super) fn with_sigv4_expiries(mut self, expiries: Vec<sigv4_expiry::Declaration>) -> Self {
        self.sigv4_expiries = expiries;
        self
    }

    fn filter_implicit_fields(&self, source: &Value, selected: &mut Vec<SelectedGlobalField>) {
        if self.http_request && !matches!(source, Value::Object(_) | Value::Array(_)) {
            selected.retain(|field| field.origin == FieldOrigin::Declared);
        }
    }
}

impl DocumentPolicy for GlobalDocumentPolicy {
    fn passthrough_scalar(&self, source: &Value) -> Result<bool> {
        policy(&self.owner)
            .field_plan()
            .passthrough_scalar(source, self.clocks, &self.scalar_facts)
    }

    fn may_compare_unclaimed(&self) -> bool {
        let plan = policy(&self.owner);
        plan.infers_positional_identities() || plan.auth_matcher().is_some()
    }

    fn strict_document_at(&self, source: &Value, pointer: &str) -> bool {
        let plan = policy(&self.owner);
        // The default matcher also exists with no signing keys. Only an
        // authenticated candidate needs the full policy comparison.
        plan.fields.is_empty()
            && !plan.infers_positional_identities()
            && self.sigv4_expiries.is_empty()
            && !source
                .pointer(pointer)
                .and_then(Value::as_str)
                .is_some_and(|value| {
                    plan.auth_matcher()
                        .is_some_and(|matcher| matcher.may_recognize_value(value))
                })
    }

    fn infers_positional_identities(&self) -> bool {
        policy(&self.owner).infers_positional_identities()
    }

    fn infers_positional_identities_at(&self, source: &Value) -> bool {
        self.infers_positional_identities()
            && (!self.http_request || matches!(source, Value::Object(_) | Value::Array(_)))
    }

    fn session_references(&self) -> Option<traffic_contract::identity::SessionReferences> {
        self.infers_positional_identities()
            .then(|| self.owner.values.session_references())
            .flatten()
    }

    fn session_string_identity_match(&self, source: &str, target: &str) -> Option<bool> {
        self.owner
            .values
            .session_string_identity_match(source, target)
    }

    fn compare_declared_string_identity(
        &self,
        field: &str,
        source: &str,
        target: &str,
        clocks: AnchorClocks,
    ) -> Option<Comparison> {
        let pointer = format!("/{}", field.replace('~', "~0").replace('/', "~1"));
        if !matches!(
            policy(&self.owner).fields.get(&pointer),
            Some(crate::policy::GlobalField::Identity { .. })
        ) {
            return None;
        }
        let document = |text: &str| {
            Value::Object(
                [(field.to_owned(), Value::String(text.to_owned()))]
                    .into_iter()
                    .collect(),
            )
        };
        let mut result = self
            .compare(&document(source), &document(target), &[], clocks)
            .unwrap_or_default();
        if result.passed()
            && !result
                .identity_pairs()
                .iter()
                .any(|pair| pair.position.is_none() && pair.source != pair.target)
        {
            result
                .differences
                .push(traffic_contract::compare::Difference {
                    pointer,
                    reason: "value does not satisfy its declared identity format".into(),
                });
        }
        Some(result)
    }

    fn authenticated_paths(
        &self,
        source: &Value,
        target: &Value,
        clocks: AnchorClocks,
    ) -> Vec<String> {
        policy(&self.owner)
            .auth_matcher()
            .map(|matcher| matcher.matching_string_paths(source, target, clocks))
            .unwrap_or_default()
    }
    fn prepare_delivery(
        &self,
        source: &serde_json::Value,
    ) -> Result<Option<Box<dyn traffic_policy_value::PreparedDocumentDelivery>>> {
        delivery::prepare(self, source)
    }

    fn paths(&self, source: &Value) -> Result<Vec<String>> {
        if self.http_request || !self.sigv4_expiries.is_empty() {
            return Ok(self.prepare_source(source)?.paths);
        }
        global::policy_paths(source, policy(&self.owner), self.clocks)
    }

    fn prepare_source(&self, source: &Value) -> Result<DocumentPolicyPreparation> {
        self.prepare_projected_source(&LogicalProjection::new(source)?)
    }

    fn prepare_projected_source(
        &self,
        source: &LogicalProjection<'_>,
    ) -> Result<DocumentPolicyPreparation> {
        use traffic_policy_execution::global::bind_prepared_fields;

        let plan = policy(&self.owner);
        let mut selected = plan
            .field_plan()
            .select_projected_fields(source, self.clocks)?;
        self.filter_implicit_fields(source.logical(), &mut selected);
        let mut native = formats::checks(plan, source.json())?;
        add_sigv4_checks(&self.sigv4_expiries, source, &mut native, &mut selected)?;
        let prepared = bind_prepared_fields(selected, &native);
        Ok(self.bind_fields(prepared, None))
    }

    fn prepare_json_source(
        &self,
        source: &LogicalProjection<'_>,
    ) -> Result<DocumentPolicyPreparation> {
        let mut selected = policy(&self.owner)
            .field_plan()
            .prepare_json_fields(source.logical(), self.clocks)?;
        self.filter_implicit_fields(source.logical(), &mut selected.comparison);
        let mut checks = formats::checks_at_matches(
            self.owner.clone(),
            |owner: &Arc<RequestContracts>| policy(owner) as &dyn FormatHost,
            source.json(),
            &selected.native,
        )?;
        add_sigv4_checks(
            &self.sigv4_expiries,
            source,
            &mut checks,
            &mut selected.comparison,
        )?;
        let prepared =
            traffic_policy_execution::global::bind_prepared_fields(selected.comparison, &checks);
        Ok(self.bind_fields(
            prepared,
            Some(PreparedJson {
                native: selected.native,
                checks,
                delivery_times: selected.delivery_times,
            }),
        ))
    }

    fn compare(
        &self,
        source: &Value,
        target: &Value,
        fields: &[Field<'_>],
        clocks: AnchorClocks,
    ) -> Result<Comparison> {
        self.compare_projected(&LogicalProjection::new(source)?, target, fields, clocks)
    }

    fn compare_projected(
        &self,
        source: &LogicalProjection<'_>,
        target: &Value,
        fields: &[Field<'_>],
        clocks: AnchorClocks,
    ) -> Result<Comparison> {
        self.compare_projected_target(source, target.into(), fields, clocks)
    }

    fn compare_projected_target(
        &self,
        source: &LogicalProjection<'_>,
        target: LogicalValueRef<'_>,
        fields: &[Field<'_>],
        clocks: AnchorClocks,
    ) -> Result<Comparison> {
        let plan = policy(&self.owner);
        let mut selected = plan.field_plan().select_projected_fields(source, clocks)?;
        self.filter_implicit_fields(source.logical(), &mut selected);
        compare_projected(
            self.comparison_metadata(),
            source,
            target,
            &self.owner,
            fields,
            &selected,
            clocks,
            &self.sigv4_expiries,
        )
    }
}

impl GlobalDocumentPolicy {
    fn comparison_metadata(&self) -> CompareMetadata {
        CompareMetadata {
            http_request: self.http_request,
            time_precision_tolerance: self.time_precision_tolerance,
            process_task: self.process_task,
            bounds: self.bounds,
        }
    }

    fn bind_fields(
        &self,
        prepared: traffic_policy_execution::global::PreparedGlobalFields,
        json: Option<PreparedJson>,
    ) -> DocumentPolicyPreparation {
        let fields = prepared.selected;
        let bytes = retained_fields(&fields, fields.capacity()).and_then(|bytes| {
            let json = match &json {
                Some(json) => json.retained_bytes()?,
                None => 0,
            };
            Some(size_of::<PreparedFields>() + bytes + json)
        });
        let comparison = bytes.map(|bytes| {
            Box::new(PreparedFields {
                owner: self.owner.clone(),
                clocks: self.clocks,
                fields,
                clock_independent: prepared.clock_independent,
                json,
                bytes,
                metadata: self.comparison_metadata(),
                sigv4_expiries: self.sigv4_expiries.clone(),
            }) as Box<dyn PreparedDocumentComparison>
        });
        DocumentPolicyPreparation {
            paths: prepared.paths,
            comparison,
        }
    }
}

struct PreparedJson {
    native: Vec<MatchedFormatField>,
    checks: FormatChecks<'static>,
    delivery_times: Vec<SelectedGlobalField>,
}

impl PreparedJson {
    fn retained_bytes(&self) -> Option<usize> {
        let times = retained_fields(&self.delivery_times, self.delivery_times.capacity())?;
        Some(times + self.checks.retained_bytes() + retained_native_matches(&self.native))
    }
}

fn retained_native_matches(native: &Vec<MatchedFormatField>) -> usize {
    native.capacity() * size_of::<MatchedFormatField>()
        + native
            .iter()
            .map(|field| field.pattern.capacity() + field.pointer.capacity())
            .sum::<usize>()
}

struct PreparedFields {
    owner: Arc<RequestContracts>,
    clocks: AnchorClocks,
    fields: Vec<SelectedGlobalField>,
    clock_independent: bool,
    json: Option<PreparedJson>,
    bytes: usize,
    metadata: CompareMetadata,
    sigv4_expiries: Vec<sigv4_expiry::Declaration>,
}

impl PreparedDocumentComparison for PreparedFields {
    fn applies_at(&self, clocks: AnchorClocks) -> bool {
        self.clocks.observation().source == clocks.observation().source
    }

    fn derive_times(
        &self,
        source: &serde_json::Value,
        clocks: AnchorClocks,
    ) -> Result<Option<(serde_json::Value, Comparison)>> {
        let Some(json) = &self.json else {
            return Ok(None);
        };
        if json.delivery_times.is_empty()
            || !json.native.is_empty()
            || !self.applies_at(clocks)
            || !self
                .fields
                .iter()
                .all(|field| matches!(field.contract, FieldContract::Time { .. }))
            || self
                .fields
                .iter()
                .filter(|field| field.origin == FieldOrigin::Declared)
                .count()
                != json.delivery_times.len()
        {
            return Ok(None);
        }
        traffic_policy_execution::global::derive_time_document(
            &crate::value_contract::execution_context(),
            source,
            &self.fields,
            clocks,
        )
        .map(Some)
    }

    fn compares_unix_seconds_at_root(&self) -> bool {
        matches!(self.fields.as_slice(), [field] if field.pointer.is_empty()
            && matches!(field.contract, FieldContract::Time { format: TimestampFormat::UnixSeconds, .. }))
    }

    fn clock_independent(&self) -> bool {
        self.clock_independent
    }

    fn prepare_delivery(
        &self,
        source: &serde_json::Value,
        fallback: &dyn DocumentPolicy,
    ) -> Result<Option<Box<dyn PreparedDocumentDelivery>>> {
        let Some(json) = &self.json else {
            return fallback.prepare_delivery(source);
        };
        delivery::prepare_matched(self.owner.clone(), self.clocks, source, &self.fields, json)
    }

    fn compare(
        &self,
        source: &Value,
        target: &Value,
        fields: &[Field<'_>],
        clocks: AnchorClocks,
    ) -> Result<Comparison> {
        self.compare_projected(&LogicalProjection::new(source)?, target, fields, clocks)
    }

    fn compare_projected(
        &self,
        source: &LogicalProjection<'_>,
        target: &Value,
        fields: &[Field<'_>],
        clocks: AnchorClocks,
    ) -> Result<Comparison> {
        self.compare_projected_target(source, target.into(), fields, clocks)
    }

    fn compare_projected_target(
        &self,
        source: &LogicalProjection<'_>,
        target: LogicalValueRef<'_>,
        fields: &[Field<'_>],
        clocks: AnchorClocks,
    ) -> Result<Comparison> {
        if let Some(json) = &self.json {
            return Ok(self.compare_bound_json(json, source, target, fields, clocks, true));
        }
        compare_projected(
            self.metadata,
            source,
            target,
            &self.owner,
            fields,
            &self.fields,
            clocks,
            &self.sigv4_expiries,
        )
    }

    fn compare_source_coverage(
        &self,
        source: &LogicalProjection<'_>,
        target: &Value,
        fields: &[Field<'_>],
        clocks: AnchorClocks,
    ) -> Result<Comparison> {
        if let Some(json) = &self.json {
            return Ok(self.compare_bound_json(json, source, target.into(), fields, clocks, false));
        }
        // An inferred scalar time accepts the identical Source by definition.
        // No clock, inference or validation is emitted by that exact match.
        if fields.is_empty()
            && std::ptr::eq(source.logical(), target)
            && !matches!(target, Value::Array(_) | Value::Object(_))
            && let [field] = self.fields.as_slice()
            && field.origin == FieldOrigin::Inferred
            && field.pointer.is_empty()
            && field.rule_id == "builtin.time"
            && matches!(field.contract, FieldContract::Time { .. })
            && crate::value_contract::execution_context()
                .metadata
                .accepts_exact_time(field.rule_id)
        {
            let mut comparison = Comparison::default();
            comparison.evaluated.insert(field.rule_id.to_owned());
            return Ok(comparison);
        }
        self.compare_projected(source, target, fields, clocks)
    }

    fn retained_bytes(&self) -> usize {
        self.bytes
    }
}

impl PreparedFields {
    fn compare_bound_json(
        &self,
        json: &PreparedJson,
        source: &LogicalProjection<'_>,
        target: LogicalValueRef<'_>,
        fields: &[Field<'_>],
        clocks: AnchorClocks,
        collect_identities: bool,
    ) -> Comparison {
        let base = crate::value_contract::execution_context();
        let plan = policy(&self.owner);
        let auth = traffic_policy_value::auth::Metadata::for_plan(base.metadata, plan)
            .with_empty_string_presence(self.metadata.http_request)
            .with_time_precision_tolerance(self.metadata.time_precision_tolerance)
            .with_positional_identities(collect_identities && plan.infers_positional_identities());
        let context = traffic_policy_execution::ExecutionContext {
            metadata: auth.rules(),
            ..base
        };
        traffic_policy_execution::global::compare_selected_fields(
            &context,
            source,
            target,
            fields,
            &self.fields,
            &json.checks,
            clocks,
        )
    }
}

fn policy(owner: &RequestContracts) -> &crate::policy::CompiledJsonPolicy {
    owner
        .global_json()
        .expect("prepared global document policy")
}

#[derive(Clone, Copy)]
struct CompareMetadata {
    http_request: bool,
    time_precision_tolerance: bool,
    process_task: Option<uuid::Uuid>,
    bounds: Option<[chrono::NaiveDateTime; 2]>,
}

#[allow(clippy::too_many_arguments)]
fn compare_projected(
    metadata: CompareMetadata,
    source: &LogicalProjection<'_>,
    target: LogicalValueRef<'_>,
    owner: &RequestContracts,
    fields: &[Field<'_>],
    selected: &[SelectedGlobalField],
    clocks: AnchorClocks,
    sigv4_expiries: &[sigv4_expiry::Declaration],
) -> Result<Comparison> {
    let plan = policy(owner);
    let base = crate::value_contract::execution_context();
    let auth = traffic_policy_value::auth::Metadata::new(base.metadata, None)
        .with_empty_string_presence(metadata.http_request)
        .with_time_precision_tolerance(metadata.time_precision_tolerance);
    let context = traffic_policy_execution::ExecutionContext {
        metadata: auth.rules(),
        ..base
    };
    if !sigv4_expiries.is_empty() {
        let mut checks = formats::checks(plan, source.json())?;
        let mut selected = selected.to_vec();
        add_sigv4_checks(sigv4_expiries, source, &mut checks, &mut selected)?;
        let auth = traffic_policy_value::auth::Metadata::for_plan(context.metadata, plan);
        let context = traffic_policy_execution::ExecutionContext {
            metadata: auth.rules(),
            ..context
        };
        return Ok(traffic_policy_execution::global::compare_selected_fields(
            &context, source, target, fields, &selected, &checks, clocks,
        ));
    }
    let compare = |clocks| {
        traffic_policy_execution::global::compare_projected_fields(
            &context,
            source,
            target,
            plan,
            fields,
            Some(selected),
            clocks,
        )
    };
    if let Some(task) = metadata.process_task
        && fields.is_empty()
        && let [field] = selected
        && field.origin == FieldOrigin::Inferred
        && field.pointer.is_empty()
        && field.rule_id == "builtin.time"
        && matches!(
            field.contract,
            FieldContract::Time {
                format: TimestampFormat::SqlDatetime,
                ..
            }
        )
        && let (Some(left), Some(right)) = (source.logical().as_str(), target.logical().as_str())
        && left != right
    {
        return owner.compare_task_time(
            (task, left.into(), right.into()),
            metadata.bounds,
            clocks,
            compare,
        );
    }
    compare(clocks)
}

fn add_sigv4_checks(
    contracts: &[sigv4_expiry::Declaration],
    source: &LogicalProjection<'_>,
    checks: &mut FormatChecks<'_>,
    selected: &mut Vec<SelectedGlobalField>,
) -> Result<()> {
    if contracts.is_empty() {
        return Ok(());
    }
    let mut paths = BTreeSet::new();
    for contract in contracts {
        for pointer in checks.extend_sigv4_expiry(source.json(), contract, |pointer| {
            selected
                .iter()
                .any(|field| field.origin != FieldOrigin::Inferred && field.pointer == pointer)
        })? {
            ensure!(
                paths.insert(pointer),
                "overlapping reviewed SigV4 expiry selections"
            );
        }
    }
    selected
        .retain(|field| field.origin != FieldOrigin::Inferred || !paths.contains(&field.pointer));
    Ok(())
}

fn retained_fields(fields: &[SelectedGlobalField], capacity: usize) -> Option<usize> {
    let base = capacity * size_of::<SelectedGlobalField>();
    fields.iter().try_fold(base, |bytes, field| {
        let owned = match &field.contract {
            FieldContract::Exact
            | FieldContract::IdentityAnchor
            | FieldContract::Unordered
            | FieldContract::Duration { .. } => 0,
            FieldContract::Identity { prefix, .. } => prefix.capacity(),
            FieldContract::Time {
                utc_offset,
                clock_group,
                clock_scope,
                ..
            } => {
                let scope = match clock_scope {
                    ClockScope::Entity { relative_pointer } => relative_pointer.capacity(),
                    ClockScope::Shared | ClockScope::ArrayElement => 0,
                };
                scope
                    + utc_offset.as_ref().map_or(0, String::capacity)
                    + clock_group.as_ref().map_or(0, String::capacity)
            }
            // Extension options and predicates do not have a fixed retained layout.
            FieldContract::Policy(_) | FieldContract::Conditional { .. } => return None,
        };
        Some(bytes + field.pattern.capacity() + field.pointer.capacity() + owned)
    })
}
