//! Native evidence capabilities installed by application composition.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use crate::observation::{NativeSummaries, NativeSummary, RecordingSummary, TrafficInteraction};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use traffic_model::{attribution::DependencyOwner, recording::ProtocolRef};
pub mod index;
mod payload;
#[cfg(test)]
mod payload_tests;
mod recording_summary;
#[cfg(test)]
mod summary_view_tests;
mod timing;
mod value;
pub use payload::{EvidenceSecrets, MessageSide};
pub use recording_summary::RecordingSummaries;
pub use timing::SourceTiming;
pub use value::{ValueEvidence, ValueObservation, ValueQuery, ValueReader};

pub struct MessageEvidence {
    pub request: Option<Arc<dyn crate::message::ProtocolMessage>>,
    pub response: Option<Arc<dyn crate::message::ProtocolMessage>>,
    pub timing: SourceTiming,
}

/// Authenticated storage is owned by the host. Protocol implementations decode
/// their native payload without depending on its physical location or reader.
pub trait RecordSource {
    fn load<T: serde::de::DeserializeOwned>(&self) -> Result<T>;

    /// Authenticated encoded size, when the storage owner can supply it.
    /// Bounded native projections can reject unavailable or oversized records
    /// before reading their payloads.
    fn byte_len(&self) -> Option<u64> {
        None
    }
}

/// A validated ownership selector for an outgoing, single-use exchange.
/// The engine supplies sealed evidence and owns task and scope membership.
pub trait FiniteProcessRequest: Send + Sync {
    fn event_types(&self) -> &'static [&'static str];
    /// Prefilter using the bounded request projection.
    fn matches_request(&self, event: &Value) -> bool;
    /// Confirm the selector and finite response on the complete original.
    fn matches_evidence(&self, event: &Value) -> Result<bool>;
}

/// Protocol-local facts collected while semantic dependencies are written.
pub trait SessionScopeFacts: Send + Sync {
    fn observe(&mut self, event: &Value) -> Result<()>;
    fn finish(self: Box<Self>) -> Result<Vec<crate::connection::SessionDecision>>;
}

/// Native proof available from a bounded prefix of each connection. The
/// provider selects its own window and validates the complete wire sequence.
pub struct SessionSetup {
    pub proof: crate::connection::DriverPrelude,
    pub prefix_records: usize,
    pub facts: Box<dyn SessionScopeFacts>,
}

/// Sealed admissions selected for transaction reproof on their native connections.
#[derive(Default)]
pub struct TransactionReproofAnchors {
    /// Exclusive frontier of an explicitly incomplete diagnostic replay.
    pub prefix_end: Option<u64>,
    pub pool_setup: BTreeSet<u64>,
    pub in_transaction: BTreeSet<u64>,
    pub sealed: BTreeSet<u64>,
    pub unverified: BTreeSet<u64>,
    pub transaction_starts: BTreeSet<u64>,
}

pub trait EvidenceAdapter: Send + Sync {
    fn schema(&self) -> &'static str;
    fn session_scope_facts(&self) -> Option<Box<dyn SessionScopeFacts>> {
        None
    }
    fn session_setup(&self) -> Option<SessionSetup> {
        None
    }
    /// Reprove selected transactions from sealed native connection evidence.
    fn session_transaction_reproof(
        &self,
        _anchors: &Arc<TransactionReproofAnchors>,
    ) -> Option<Box<dyn SessionScopeFacts>> {
        None
    }
    /// Recheck Source operations after a sealed driver-prelude boundary.
    /// A proof covering a required request must retain the entire operation.
    fn session_prelude_continuation(
        &self,
        _proof: crate::connection::DriverPrelude,
        _sequence: u64,
        _retained_requests: &Arc<BTreeSet<u64>>,
    ) -> Option<Box<dyn SessionScopeFacts>> {
        None
    }
    fn proof_selector(&self, event: &Value) -> Value {
        serde_json::json!({"event_type":event["event_type"], "capture":event["capture"], "capture_complete":event["capture_complete"]})
    }
    fn capture_complete(&self, _event: &Value) -> bool {
        true
    }
    /// Case lookup groups that establish connection or subscription state
    /// before the Case opens. Ordinary records can remain deferred.
    fn startup_indexes(&self) -> &'static [&'static str] {
        &[]
    }

    fn lookup_projection(&self, event: &Value) -> Result<index::IndexProjection> {
        self.index_projection(event)
    }
    fn index_projection(&self, event: &Value) -> Result<index::IndexProjection> {
        Ok(index::IndexProjection::record(event.clone()))
    }
    fn event_types(&self) -> &'static [&'static str];
    fn discovery_annotations(
        &self,
        _event: &Value,
        _side: MessageSide,
    ) -> Result<serde_json::Map<String, Value>> {
        Ok(serde_json::Map::new())
    }
    fn query_value(
        &self,
        _event: &Value,
        _payload: &[u8],
        _query: ValueQuery<'_>,
        _reader: &dyn ValueReader,
    ) -> Result<Option<ValueEvidence>> {
        Ok(None)
    }
    fn source_payload(
        &self,
        _protocol: &str,
        _event: &Value,
        _side: MessageSide,
        _secrets: &dyn EvidenceSecrets,
    ) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn supports_replay(&self, event: &Value) -> bool;
    fn include_in_recording_summary(&self, event: &Value) -> bool {
        event["capture"]["semantic_required"] != false
    }
    fn recording_summary(&self) -> Option<Box<dyn RecordingSummary>> {
        None
    }
    fn recording_safety_issue(&self, _event: &Value) -> Option<String> {
        None
    }
    fn supports_input_timing(&self, _event_type: &str) -> bool {
        false
    }
    fn source_timing(&self, _event: &Value) -> SourceTiming {
        SourceTiming::Unsupported
    }
    fn connection_endpoint(&self, event: &Value) -> Result<Option<crate::connection::Endpoint>> {
        let Some(endpoint) = self
            .interaction(event)
            .and_then(|interaction| interaction.endpoint)
        else {
            return Ok(None);
        };
        let authority = endpoint.parse::<http::uri::Authority>()?;
        Ok(authority
            .port_u16()
            .map(|port| crate::connection::Endpoint {
                host: crate::observation::normalize_host(authority.host()),
                port,
            }))
    }
    fn finite_reference(&self, event: &Value) -> Result<Option<ProtocolRef>> {
        capture_reference(event)
    }
    fn supports_interaction_inventory(&self) -> bool {
        true
    }
    fn case_target(&self, event: &Value) -> Result<Option<crate::observation::CaseTarget>> {
        Ok(self
            .interaction(event)
            .and_then(crate::observation::CaseTarget::from_interaction))
    }
    fn interaction(&self, _event: &Value) -> Option<TrafficInteraction> {
        None
    }
    fn process_summary_types(&self) -> &'static [&'static str] {
        &[]
    }
    fn process_summary_key(&self, _event: &Value) -> Option<&'static str> {
        None
    }
    fn process_summary(&self, _name: &str) -> Option<Box<dyn NativeSummary>> {
        None
    }
    fn process_summary_view(
        &self,
        _name: &str,
        value: &Value,
        _detail_limit: usize,
    ) -> Result<Value> {
        Ok(value.clone())
    }
}

fn capture_reference(event: &Value) -> Result<Option<ProtocolRef>> {
    if event["capture"]["semantic_required"] != true {
        return Ok(None);
    }
    let exchange_id = event["capture"]["exchange_id"]
        .as_str()
        .context("Source dependency has no framework capture identity")?
        .parse()?;
    Ok(Some(ProtocolRef::exchange("capture", exchange_id)))
}

#[derive(Clone)]
struct Registration {
    name: String,
    adapter: Arc<dyn EvidenceAdapter>,
}

/// An installed adapter owns one protocol. Historical readers can cover
/// several protocols but never acquire an active identity.
struct IndexBinding<'a> {
    owner: Option<&'a str>,
    adapter: &'a dyn EvidenceAdapter,
}

/// Connect failures are replayable only with explicit Case ownership.
/// Other events delegate completeness and support to their native provider.
pub fn supports_recorded_dependency(
    event: &Value,
    owner: &DependencyOwner,
    registry: &EvidenceRegistry,
) -> bool {
    if event["event_type"] == "dependency_connect_failure" {
        return matches!(owner, DependencyOwner::Case { .. })
            && event["replay_safe"] != false
            && event["capture_complete"] != false
            && event["_capture_complete"] != false;
    }
    registry.supports_replay(event)
}

/// Stable identity of the installed projections and their execution roles.
/// A historical adapter never establishes a replay obligation's support.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRevisions {
    pub active: BTreeMap<String, String>,
    pub historical: BTreeMap<String, String>,
}

/// Frozen with the connection providers. Unknown events retain an unsupported
/// obligation, including when no parser is installed for their native payload.
#[derive(Clone, Default)]
pub struct EvidenceRegistry {
    revisions: Arc<EvidenceRevisions>,
    registrations: Vec<Registration>,
    index_fallbacks: Vec<Registration>,
    events: BTreeMap<&'static str, usize>,
    summaries: BTreeMap<&'static str, usize>,
}

impl std::fmt::Debug for EvidenceRegistry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.revisions().fmt(formatter)
    }
}

impl EvidenceRegistry {
    pub fn startup_indexes(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.registrations
            .iter()
            .flat_map(|entry| entry.adapter.startup_indexes().iter().copied())
    }

    pub fn session_scope_facts(&self) -> BTreeMap<String, Box<dyn SessionScopeFacts>> {
        self.registrations
            .iter()
            .filter_map(|entry| Some((entry.name.clone(), entry.adapter.session_scope_facts()?)))
            .collect()
    }

    pub fn session_setups(&self) -> BTreeMap<&str, SessionSetup> {
        self.registrations
            .iter()
            .filter_map(|entry| Some((entry.name.as_str(), entry.adapter.session_setup()?)))
            .collect()
    }

    pub fn session_transaction_reproof(
        &self,
        anchors: &Arc<TransactionReproofAnchors>,
    ) -> BTreeMap<String, Box<dyn SessionScopeFacts>> {
        self.registrations
            .iter()
            .filter_map(|entry| {
                Some((
                    entry.name.clone(),
                    entry.adapter.session_transaction_reproof(anchors)?,
                ))
            })
            .collect()
    }

    pub fn session_prelude_continuation(
        &self,
        proof: crate::connection::DriverPrelude,
        sequence: u64,
        retained_requests: &Arc<BTreeSet<u64>>,
    ) -> Option<Box<dyn SessionScopeFacts>> {
        self.registrations.iter().find_map(|entry| {
            entry
                .adapter
                .session_prelude_continuation(proof, sequence, retained_requests)
        })
    }

    /// Read-only historical projections never reserve executable event names.
    pub fn register_index_fallback(
        &mut self,
        name: &str,
        adapter: Arc<dyn EvidenceAdapter>,
    ) -> Result<()> {
        ensure!(
            !name.is_empty() && !adapter.schema().is_empty(),
            "index adapter identity is empty"
        );
        ensure!(
            self.registrations
                .iter()
                .chain(&self.index_fallbacks)
                .all(|entry| entry.name != name),
            "evidence adapter is already registered"
        );
        for kind in adapter.event_types() {
            ensure!(
                !kind.is_empty()
                    && self
                        .index_fallbacks
                        .iter()
                        .all(|entry| !entry.adapter.event_types().contains(kind)),
                "index fallback event type is empty or already registered"
            );
        }
        Arc::make_mut(&mut self.revisions)
            .historical
            .insert(name.to_owned(), adapter.schema().to_owned());
        self.index_fallbacks.push(Registration {
            name: name.into(),
            adapter,
        });
        Ok(())
    }

    fn index_binding(&self, event: &Value) -> Option<IndexBinding<'_>> {
        let kind = event["event_type"].as_str()?;
        if let Some(index) = self.events.get(kind) {
            let entry = &self.registrations[*index];
            return Some(IndexBinding {
                owner: Some(&entry.name),
                adapter: entry.adapter.as_ref(),
            });
        }
        self.index_fallbacks
            .iter()
            .find(|entry| entry.adapter.event_types().contains(&kind))
            .map(|entry| IndexBinding {
                owner: None,
                adapter: entry.adapter.as_ref(),
            })
    }

    fn index_adapter(&self, event: &Value) -> Option<&dyn EvidenceAdapter> {
        self.index_binding(event).map(|binding| binding.adapter)
    }

    pub fn capture_complete(&self, event: &Value) -> bool {
        event["capture_complete"] != false
            && event["capture_incomplete"] != true
            && event["capture_failure"] != true
            && event["_capture_complete"] != false
            && self
                .index_adapter(event)
                .is_none_or(|adapter| adapter.capture_complete(event))
    }
    pub fn proof_selector(&self, event: &Value) -> Value {
        let mut selected = match self.index_adapter(event) {
            Some(adapter) => adapter.proof_selector(event),
            None => {
                serde_json::json!({"event_type":event["event_type"],"capture":event["capture"]})
            }
        };
        if let Some(fields) = selected.as_object_mut() {
            fields.insert(
                "_capture_complete".into(),
                self.capture_complete(event).into(),
            );
        }
        selected
    }
    pub fn lookup_projection(&self, event: &Value) -> Result<index::IndexProjection> {
        match self.index_adapter(event) {
            Some(adapter) => adapter.lookup_projection(event),
            None => Ok(index::IndexProjection::record(event.clone())),
        }
    }
    pub fn index_projection(&self, event: &Value) -> Result<index::IndexProjection> {
        match self.index_adapter(event) {
            Some(adapter) => adapter.index_projection(event),
            None => index::compact_unknown(event),
        }
    }
    pub fn discovery_annotations(
        &self,
        event: &Value,
        side: MessageSide,
    ) -> Result<serde_json::Map<String, Value>> {
        match event["event_type"]
            .as_str()
            .and_then(|kind| self.events.get(kind))
        {
            Some(index) => self.registrations[*index]
                .adapter
                .discovery_annotations(event, side),
            None => Ok(serde_json::Map::new()),
        }
    }
    pub fn process_summary_views(
        &self,
        values: &BTreeMap<String, Value>,
        detail_limit: usize,
    ) -> Result<BTreeMap<String, Value>> {
        values
            .iter()
            .map(|(name, value)| {
                let view = match self.summaries.get(name.as_str()) {
                    Some(index) => self.registrations[*index].adapter.process_summary_view(
                        name,
                        value,
                        detail_limit,
                    )?,
                    None => value.clone(),
                };
                Ok((name.clone(), view))
            })
            .collect()
    }
    pub fn query_value(
        &self,
        event: &Value,
        payload: &[u8],
        query: ValueQuery<'_>,
        reader: &dyn ValueReader,
    ) -> Result<Option<ValueEvidence>> {
        match event["event_type"]
            .as_str()
            .and_then(|kind| self.events.get(kind))
        {
            Some(index) => self.registrations[*index]
                .adapter
                .query_value(event, payload, query, reader),
            None => Ok(None),
        }
    }
    pub fn source_payload(
        &self,
        protocol: &str,
        event: &Value,
        side: MessageSide,
        secrets: &dyn EvidenceSecrets,
    ) -> Result<Option<Vec<u8>>> {
        match event["event_type"]
            .as_str()
            .and_then(|kind| self.events.get(kind))
        {
            Some(index) => self.registrations[*index]
                .adapter
                .source_payload(protocol, event, side, secrets),
            None => Ok(None),
        }
    }
    pub fn connection_endpoint(
        &self,
        event: &Value,
    ) -> Result<Option<crate::connection::Endpoint>> {
        match event["event_type"]
            .as_str()
            .and_then(|kind| self.events.get(kind))
        {
            Some(index) => self.registrations[*index]
                .adapter
                .connection_endpoint(event),
            None => Ok(None),
        }
    }
    pub fn recording_safety_issue(&self, event: &Value) -> Option<String> {
        self.registrations
            .iter()
            .find_map(|entry| entry.adapter.recording_safety_issue(event))
    }
    pub fn supports_input_timing(&self, event_type: &str) -> bool {
        self.events.get(event_type).is_some_and(|index| {
            self.registrations[*index]
                .adapter
                .supports_input_timing(event_type)
        })
    }

    pub fn source_timing(&self, event: &Value) -> SourceTiming {
        event["event_type"]
            .as_str()
            .and_then(|kind| self.events.get(kind))
            .map_or(SourceTiming::Unsupported, |index| {
                self.registrations[*index].adapter.source_timing(event)
            })
    }
    pub fn finite_reference(&self, event: &Value) -> Result<Option<ProtocolRef>> {
        if event["capture"]["semantic_required"] == false {
            return Ok(None);
        }
        match event["event_type"]
            .as_str()
            .and_then(|kind| self.events.get(kind))
        {
            Some(index) => self.registrations[*index].adapter.finite_reference(event),
            None => capture_reference(event),
        }
    }

    pub fn supports_interaction_inventory(&self, event: &Value) -> bool {
        if event["capture"]["semantic_required"] == false {
            return true;
        }
        event["event_type"]
            .as_str()
            .and_then(|kind| self.events.get(kind))
            .is_some_and(|index| {
                self.registrations[*index]
                    .adapter
                    .supports_interaction_inventory()
            })
    }

    pub(crate) fn has_owner(&self, name: &str) -> bool {
        self.registrations
            .iter()
            .chain(&self.index_fallbacks)
            .any(|entry| entry.name == name)
    }

    pub fn register(&mut self, name: &str, adapter: Arc<dyn EvidenceAdapter>) -> Result<()> {
        ensure!(!name.is_empty(), "evidence adapter name is empty");
        ensure!(
            !adapter.schema().is_empty(),
            "evidence adapter schema is empty"
        );
        ensure!(
            self.registrations
                .iter()
                .chain(&self.index_fallbacks)
                .all(|entry| entry.name != name),
            "evidence adapter is already registered"
        );
        let mut events = self.events.clone();
        let mut summaries = self.summaries.clone();
        let index = self.registrations.len();
        for kind in adapter.event_types() {
            ensure!(!kind.is_empty(), "native event type is empty");
            ensure!(
                events.insert(kind, index).is_none(),
                "native event type is already registered"
            );
        }
        for name in adapter.process_summary_types() {
            ensure!(
                ![
                    "name",
                    "interactions",
                    "bootstrap_interactions",
                    "runtime_interactions",
                    "other_phase_interactions",
                    "unresolved_interactions",
                    "observations",
                    "omitted_interactions",
                    "truncated"
                ]
                .contains(name),
                "native summary shadows framework process counters"
            );
            ensure!(
                !name.is_empty() && summaries.insert(name, index).is_none(),
                "native summary type is empty or already registered"
            );
        }
        Arc::make_mut(&mut self.revisions)
            .active
            .insert(name.to_owned(), adapter.schema().to_owned());
        self.registrations.push(Registration {
            name: name.into(),
            adapter,
        });
        self.events = events;
        self.summaries = summaries;
        Ok(())
    }

    pub(crate) fn replace(
        &mut self,
        old_name: &str,
        name: &str,
        adapter: Option<Arc<dyn EvidenceAdapter>>,
    ) -> Result<()> {
        let mut replacement = Self::default();
        for entry in &self.index_fallbacks {
            replacement.register_index_fallback(&entry.name, entry.adapter.clone())?;
        }
        for entry in &self.registrations {
            if entry.name != old_name {
                replacement.register(&entry.name, entry.adapter.clone())?;
            }
        }
        if let Some(adapter) = adapter {
            replacement.register(name, adapter)?;
        }
        *self = replacement;
        Ok(())
    }

    pub fn supports_replay(&self, event: &Value) -> bool {
        if event["capture_complete"] == false || event["_capture_complete"] == false {
            return false;
        }
        let Some(index) = event["event_type"]
            .as_str()
            .and_then(|kind| self.events.get(kind))
        else {
            return false;
        };
        self.registrations[*index].adapter.supports_replay(event)
    }

    pub fn owner(&self, event: &Value) -> Option<&str> {
        self.owner_for_event_type(event["event_type"].as_str()?)
    }

    pub(crate) fn owner_for_event_type(&self, event_type: &str) -> Option<&str> {
        let index = self.events.get(event_type)?;
        Some(&self.registrations[*index].name)
    }

    /// Compare cache identity without allocating a map per Case or event.
    pub fn revisions(&self) -> &EvidenceRevisions {
        &self.revisions
    }

    /// Diagnostic projections may also read known historical event types.
    /// As with evidence indexes, any active owner takes precedence.
    pub fn case_target(&self, event: &Value) -> Result<Option<crate::observation::CaseTarget>> {
        let Some(binding) = self.index_binding(event) else {
            return Ok(None);
        };
        let Some(target) = binding.adapter.case_target(event)? else {
            return Ok(None);
        };
        if let Some(owner) = binding.owner {
            ensure!(
                target.protocol == owner,
                "Case target protocol differs from registered evidence owner {owner}"
            );
        }
        Ok(Some(target))
    }

    pub fn interaction(&self, event: &Value) -> Option<TrafficInteraction> {
        let index = self.events.get(event["event_type"].as_str()?)?;
        self.registrations[*index].adapter.interaction(event)
    }

    pub fn observe_process(
        &self,
        summaries: &mut NativeSummaries,
        event: &Value,
        endpoint: Option<&str>,
    ) -> Result<()> {
        let Some(index) = event["event_type"]
            .as_str()
            .and_then(|kind| self.events.get(kind))
        else {
            return Ok(());
        };
        let adapter = &self.registrations[*index].adapter;
        let Some(name) = adapter.process_summary_key(event) else {
            return Ok(());
        };
        ensure!(
            self.summaries.get(name) == Some(index),
            "native process summary has no registered owner"
        );
        if !summaries.values.contains_key(name) {
            let summary = adapter
                .process_summary(name)
                .ok_or_else(|| anyhow::anyhow!("native process summary has no accumulator"))?;
            summaries.values.insert(name.into(), summary);
        }
        summaries
            .values
            .get_mut(name)
            .expect("native summary was initialized")
            .observe(event, endpoint);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct CustomEvidence {
        event: &'static [&'static str],
    }

    impl EvidenceAdapter for CustomEvidence {
        fn schema(&self) -> &'static str {
            "custom/v1"
        }
        fn event_types(&self) -> &'static [&'static str] {
            self.event
        }
        fn supports_replay(&self, event: &Value) -> bool {
            event["native_complete"] == true
        }
    }

    #[test]
    fn unknown_native_events_acquire_support_only_from_their_registered_owner() {
        let event = json!({"event_type":"custom_call", "native_complete":true});
        let mut registry = EvidenceRegistry::default();
        assert!(!registry.supports_replay(&event));
        registry
            .register(
                "custom",
                Arc::new(CustomEvidence {
                    event: &["custom_call"],
                }),
            )
            .unwrap();
        assert!(registry.supports_replay(&event));
        for field in ["capture_complete", "_capture_complete", "native_complete"] {
            let mut incomplete = event.clone();
            incomplete[field] = json!(false);
            assert!(!registry.supports_replay(&incomplete));
        }
        let mut native_field = event;
        native_field["replay_safe"] = json!(false);
        assert!(registry.supports_replay(&native_field));
    }

    #[test]
    fn duplicate_event_registration_and_failed_replacement_preserve_the_original_registry() {
        let mut registry = EvidenceRegistry::default();
        registry
            .register(
                "first",
                Arc::new(CustomEvidence {
                    event: &["custom_call"],
                }),
            )
            .unwrap();
        registry
            .register(
                "second",
                Arc::new(CustomEvidence {
                    event: &["other_call"],
                }),
            )
            .unwrap();
        let before = registry.revisions().clone();
        assert!(
            registry
                .register(
                    "third",
                    Arc::new(CustomEvidence {
                        event: &["new_call", "custom_call"]
                    })
                )
                .is_err()
        );
        assert!(
            registry
                .replace(
                    "first",
                    "first",
                    Some(Arc::new(CustomEvidence {
                        event: &["other_call"]
                    }))
                )
                .is_err()
        );
        let after = registry.revisions();
        assert_eq!(&before, after);
        assert!(
            !registry.supports_replay(&json!({"event_type":"new_call","native_complete":true}))
        );
        assert!(
            registry.supports_replay(&json!({"event_type":"custom_call","native_complete":true}))
        );
    }

    #[test]
    fn finite_references_use_the_installed_native_evidence_owner() {
        struct NativeReferences;
        impl EvidenceAdapter for NativeReferences {
            fn schema(&self) -> &'static str {
                "custom-reference/v1"
            }
            fn event_types(&self) -> &'static [&'static str] {
                &["custom_delivery"]
            }
            fn supports_replay(&self, _: &Value) -> bool {
                true
            }
            fn finite_reference(&self, event: &Value) -> Result<Option<ProtocolRef>> {
                Ok(Some(ProtocolRef::new(
                    "custom",
                    json!({
                        "stream":event["native_stream"], "offset":event["native_offset"]
                    }),
                )?))
            }
        }
        let event =
            json!({"event_type":"custom_delivery", "native_stream":"orders", "native_offset":17});
        let mut registry = EvidenceRegistry::default();
        assert!(registry.finite_reference(&event).unwrap().is_none());
        assert!(!registry.supports_interaction_inventory(&event));
        registry
            .register("custom", Arc::new(NativeReferences))
            .unwrap();
        assert_eq!(
            serde_json::to_value(registry.finite_reference(&event).unwrap()).unwrap(),
            json!({"protocol":"custom", "stream":"orders", "offset":17})
        );
        assert!(registry.supports_interaction_inventory(&event));
        let mut observation = event;
        observation["capture"] = json!({"semantic_required":false});
        assert!(registry.finite_reference(&observation).unwrap().is_none());
    }
}
