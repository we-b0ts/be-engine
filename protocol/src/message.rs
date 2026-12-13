//! Physical value locations projected by a native protocol implementation.
use std::collections::BTreeMap;

use anyhow::Result;
use bytes::Bytes;
use serde_json::Value;

mod request_evidence;
pub use request_evidence::RequestValueEvidence;

/// Native structure contains every invariant outside the projected values.
/// Slot identities retain the complete shape and multiplicity of those values.
#[derive(Clone)]
pub struct ProjectedMessage {
    pub structure: Value,
    pub values: BTreeMap<String, ProjectedValue>,
}

impl ProjectedMessage {
    pub fn exactly_matches(&self, other: &Self) -> bool {
        self.structure == other.structure
            && self.values.len() == other.values.len()
            && self
                .values
                .iter()
                .zip(&other.values)
                .all(|((path, value), (other_path, other))| {
                    path == other_path
                        && value.scalar_encoding == other.scalar_encoding
                        && value.bytes == other.bytes
                })
    }

    /// Estimate the memory held by a parked request's reusable projection.
    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + json_heap_bytes(&self.structure)
            + self
                .values
                .iter()
                .map(|(location, value)| 128 + location.capacity() + value.retained_bytes())
                .sum::<usize>()
    }
}

pub fn json_heap_bytes(value: &Value) -> usize {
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

/// The first cache key in a request and its protocol-defined namespace.
pub struct CacheKeySlot {
    pub location: String,
    pub namespace: String,
}

/// A connection-independent read of a bounded set of keys in one namespace.
pub struct ReplayReadKeys<'a> {
    pub namespace: u64,
    pub keys: &'a [Bytes],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarEncoding {
    Utf8,
    Json,
}

#[derive(Clone)]
pub struct ProjectedValue {
    pub bytes: Bytes,
    pub scalar_encoding: ScalarEncoding,
    equivalent_bytes: Option<Bytes>,
    allow_identity_suffix: bool,
}

impl ProjectedValue {
    pub fn bytes(bytes: impl Into<Bytes>) -> Self {
        Self {
            bytes: bytes.into(),
            scalar_encoding: ScalarEncoding::Utf8,
            equivalent_bytes: None,
            allow_identity_suffix: false,
        }
    }

    pub fn json(bytes: impl Into<Bytes>) -> Self {
        Self {
            bytes: bytes.into(),
            scalar_encoding: ScalarEncoding::Json,
            equivalent_bytes: None,
            allow_identity_suffix: false,
        }
    }

    /// Opt in only for native text slots that can carry application links.
    /// Structural fields, credentials and opaque data must keep exact comparison.
    pub fn with_identity_suffix(mut self) -> Self {
        self.allow_identity_suffix = true;
        self
    }

    pub fn allows_identity_suffix(&self) -> bool {
        self.allow_identity_suffix
    }

    /// Attach a canonical form for native comparison after an exact value mismatch.
    pub fn with_equivalent_bytes(mut self, equivalent: impl Into<Bytes>) -> Self {
        self.equivalent_bytes = Some(equivalent.into());
        self
    }

    pub fn matches(&self, other: &Self) -> bool {
        self.scalar_encoding == other.scalar_encoding
            && (self.bytes == other.bytes
                || self
                    .equivalent_bytes
                    .as_ref()
                    .is_some_and(|equivalent| other.equivalent_bytes.as_ref() == Some(equivalent)))
    }

    pub fn retained_bytes(&self) -> usize {
        self.bytes.len() + self.equivalent_bytes.as_ref().map_or(0, Bytes::len)
    }
}

/// A protocol supplies locations, intrinsic structure and native encoding. The
/// framework applies codecs and field rules to the projected byte values.
pub trait ProtocolMessage: Send + Sync {
    /// A managed ingress correlation supplied by the application on this request.
    fn request_observation(&self) -> Option<&traffic_model::observation::RequestObservation> {
        None
    }

    /// A plain transaction terminator may rely on a delivered predecessor
    /// for ownership. This never authorizes an application statement.
    fn ends_native_transaction(&self) -> bool {
        false
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        None
    }

    fn command_name(&self) -> Option<&str> {
        None
    }

    /// Can this observation be answered locally before a different statement?
    fn can_reuse_before(&self, _next: &dyn ProtocolMessage) -> bool {
        false
    }

    fn same_session_identity(&self, _other: &dyn ProtocolMessage) -> bool {
        false
    }

    /// Identify the sealed prior operation that can cover a local driver control.
    fn local_control_prelude(
        &self,
        _next_source: &traffic_model::recording::ProtocolRef,
    ) -> Option<(
        traffic_model::recording::ProtocolRef,
        crate::connection::DriverPrelude,
    )> {
        None
    }

    /// A protocol may provide an equivalent wire representation for exact matching.
    fn exact_request_alternative(&self) -> Option<&dyn ProtocolMessage> {
        None
    }

    /// Prove that the Target request can be placed in the Source's original
    /// value positions without changing any values or other request semantics.
    fn exact_request_reordering_of(&self, _source: &dyn ProtocolMessage) -> bool {
        false
    }

    /// Project an exact permutation back into Source slot order, substituting
    /// only identities already committed by this session. The resulting Target
    /// values must still pass the original field rules.
    fn mapped_request_order(
        &self,
        _source: &dyn ProtocolMessage,
        _resolve: &dyn Fn(&str) -> Option<String>,
    ) -> Option<ProjectedMessage> {
        None
    }

    /// The provider binds a separately delivered callback to this request.
    fn replay_has_correlated_callback(&self) -> bool {
        false
    }

    /// Allow an exact request to arrive before binding a new identity, even
    /// when the Source window offers no later candidate.
    fn replay_wait_for_exact_before_mapping(&self) -> bool {
        false
    }

    /// Only the protocol can prove a request reads these keys without
    /// changing storage or connection state.
    fn replay_read_keys(&self) -> Option<ReplayReadKeys<'_>> {
        None
    }

    /// An ordinary read eligible for matching across independent Source
    /// connections. The host still proves request, reply and ordering constraints.
    fn replay_is_concurrent_read(&self) -> bool {
        self.replay_read_keys().is_some()
    }

    /// Cheap bound on the size retained by keeping this native message as a
    /// completed read witness. Missing estimates keep the exchange in order.
    fn replay_read_witness_bytes(&self) -> Option<usize> {
        None
    }

    /// This provider's storage effects cannot change a read on a different
    /// protocol's isolated storage. This operation still runs at its own slot.
    fn replay_has_isolated_storage(&self) -> bool {
        self.replay_read_keys().is_some()
    }

    /// Could an exact keyed reply pass this operation on the same protocol?
    fn replay_can_pass_with_read(&self, keys: &ReplayReadKeys<'_>) -> bool {
        self.replay_read_keys().is_some_and(|other| {
            other.namespace != keys.namespace
                || !keys.keys.iter().any(|key| other.keys.contains(key))
        })
    }

    /// This operation only mutates the key exposed by `cache_key_slot`.
    fn replay_writes_single_cache_key(&self) -> bool {
        false
    }

    /// A metadata probe may describe a template for a complete Source request.
    fn matches_statement_template(&self, _source: &dyn ProtocolMessage) -> bool {
        false
    }

    fn project(&self) -> Result<ProjectedMessage>;

    /// JSON paths whose identity is owned by the protocol, for example the
    /// fields of a composite callback address. Never remap them individually.
    fn protocol_identity_paths(&self, _location: &str) -> &'static [&'static str] {
        &[]
    }

    /// Bound positions where the host may use shared document policies.
    /// A protocol can keep keys, metadata and other operands byte-exact.
    fn document_slots(&self) -> Result<Option<Vec<String>>> {
        Ok(None)
    }

    fn cache_key_slot(&self) -> Result<Option<CacheKeySlot>> {
        Ok(None)
    }

    /// Stable protocol positions for reviewing whole values across recordings.
    fn review_positions(&self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    /// Stable carrier scope for relationships between equivalent positions.
    fn position_kind(&self) -> &'static str {
        std::any::type_name::<Self>()
    }

    fn position_operation(&self) -> &str {
        ""
    }

    fn position_context(&self, _projected: &ProjectedMessage) -> Result<String> {
        Ok(String::new())
    }

    fn locate(&self, selector: &Value) -> Result<Vec<String>>;
    fn evidence(&self, query: &Value) -> Result<Value>;

    /// Encode a complete Target request observation from its existing projection.
    fn encode_request_evidence(&self, _projected: &ProjectedMessage) -> Result<Vec<u8>> {
        let evidence = self.evidence(&serde_json::json!({"kind":"request"}))?;
        Ok(serde_json::to_vec(&evidence)?)
    }
}

pub trait MessageEncoder: ProtocolMessage {
    /// Project a recorded response for delivery through this same encoder.
    /// Implementations may omit comparison-only shape while retaining the value
    /// locations and the structure required by `position_context`.
    fn project_delivery(&self) -> Result<ProjectedMessage> {
        self.project()
    }

    /// This is a successful, complete read reply with no connection control.
    fn replay_is_concurrent_read_result(&self) -> bool {
        false
    }

    /// Whether exchanging these complete read results preserves the native
    /// rows or values, response termination and connection-local state.
    fn replay_equivalent_read_result(&self, _other: &dyn MessageEncoder) -> bool {
        false
    }

    fn stored(&self) -> Option<&dyn StoredMessage> {
        None
    }

    /// Estimated retained memory for an immutable decoded response.
    fn prefetch_retained_bytes(&self) -> Option<usize> {
        None
    }

    /// Encode an immutable single-frame response for read-ahead. The byte
    /// estimate covers only heap allocations beyond the retained encoder.
    fn prefetch_packet(&self, _values: &BTreeMap<String, Bytes>) -> Result<Option<(Bytes, usize)>> {
        Ok(None)
    }

    fn encode(&self, values: &BTreeMap<String, Bytes>) -> Result<Bytes>;

    fn output(
        &self,
        values: &BTreeMap<String, Bytes>,
    ) -> Result<Box<dyn crate::output::OutputStream>> {
        Ok(Box::new(crate::output::SingleOutput::new(
            self.encode(values)?,
        )))
    }

    /// Reuse this encoder's Source projection when the host has already prepared it.
    fn output_projected(
        &self,
        _source: &ProjectedMessage,
        values: &BTreeMap<String, Bytes>,
    ) -> Result<Box<dyn crate::output::OutputStream>> {
        self.output(values)
    }
}

/// An immutable response whose native payload is read only at delivery.
pub trait StoredMessage: Send + Sync {
    fn load(&self) -> Result<std::sync::Arc<dyn MessageEncoder>>;

    /// Decode an optional read witness with a budget on cold Source reads,
    /// including any out-of-line payloads referenced by the recording.
    fn load_read_witness(
        &self,
        _budget: usize,
    ) -> Result<Option<std::sync::Arc<dyn MessageEncoder>>> {
        Ok(None)
    }

    fn source_structure(&self) -> Option<&serde_json::Value> {
        None
    }
}
