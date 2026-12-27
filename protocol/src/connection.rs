//! Native connection semantics exposed to the recording and Replay hosts.
use std::{future::Future, pin::Pin, sync::Arc};

use anyhow::Result;
use bytes::Bytes;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use traffic_model::recording::ProtocolRef;

use crate::{
    capture::CaptureSnapshot,
    message::{MessageEncoder, ProtocolMessage},
};

/// Shared only by one protocol endpoint within one replay. Providers own the type.
#[derive(Default, Debug)]
pub struct ProviderState(std::sync::OnceLock<Box<dyn std::any::Any + Send + Sync>>);

impl ProviderState {
    pub fn get_or_init<T: Default + Send + Sync + 'static>(&self) -> &T {
        self.0
            .get_or_init(|| Box::<T>::default())
            .downcast_ref()
            .expect("one state type per protocol endpoint")
    }
}

pub type NativeFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;
pub type EmissionBodyDecoder = fn(Bytes) -> Result<Arc<dyn MessageEncoder>>;
pub type SessionResponseDecoder = fn(&Value) -> Result<Arc<dyn MessageEncoder>>;

pub trait OutputIo: AsyncWrite + Unpin + Send {}
impl<T: AsyncWrite + Unpin + Send + ?Sized> OutputIo for T {}

pub trait ConnectionIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ConnectionIo for T {}

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

pub fn endpoint_from_addr(value: &str) -> Option<Endpoint> {
    use crate::observation::normalize_host;
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if let Ok(addr) = value.parse::<std::net::SocketAddr>() {
        return Some(Endpoint {
            host: normalize_host(&addr.ip().to_string()),
            port: addr.port(),
        });
    }
    let (host, port) = value.rsplit_once(':')?;
    Some(Endpoint {
        host: normalize_host(host.trim_start_matches('[').trim_end_matches(']')),
        port: port.parse().ok()?,
    })
}

#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    pub endpoint: Endpoint,
    pub client_addr: Option<String>,
    pub upstream_addr: Option<String>,
    pub max_frame_bytes: usize,
}

/// Immutable protocol facts. Source ownership, clocks, policy bindings and
/// finite consumption are assigned by the host separately.
pub struct RecordedExchange {
    pub reference: ProtocolRef,
    pub endpoint: Endpoint,
    pub lane: Option<String>,
    pub response_delay: std::time::Duration,
    pub input: RecordedInput,
    pub response: Arc<dyn MessageEncoder>,
}

/// Native input semantics. An emission is enabled only after the referenced
/// real Target interaction was successfully delivered on the same connection.
/// The emission offset is relative to that successful delivery receipt.
pub enum RecordedInput {
    Request(Arc<dyn ProtocolMessage>),
    Emission {
        after: ProtocolRef,
        offset: std::time::Duration,
        /// A push that leaves the dependency's storage and command state unchanged.
        allows_independent_reads: bool,
    },
}
impl RecordedExchange {
    pub fn observation_scope(&self) -> Option<traffic_model::observation::RequestScope> {
        self.request()?
            .request_observation()
            .map(|observation| observation.scope)
    }

    pub fn request(&self) -> Option<&dyn ProtocolMessage> {
        match &self.input {
            RecordedInput::Request(request) => Some(request.as_ref()),
            _ => None,
        }
    }
}

/// Native framing, handshakes, TLS upgrades and session-local controls own their
/// transport. Business requests enter the host's shared execution flow.
pub trait ServerSession: Send {
    fn run(
        self: Box<Self>,
        io: Box<dyn ConnectionIo>,
        host: Arc<dyn RequestHost>,
    ) -> NativeFuture<'static, ()>;
}

/// Only for an explicitly routed, recording-local gap on a direct endpoint.
pub struct DirectHttpRequest<'a> {
    pub scope: traffic_model::observation::RequestScope,
    pub method: &'a str,
    pub path: &'a str,
    pub headers: &'a std::collections::BTreeMap<String, Vec<String>>,
    pub body: &'a [u8],
}

pub struct DerivedHttpResponse {
    pub status: u16,
    pub json: String,
    pub delivered: Box<dyn FnOnce() + Send>,
}

pub trait RequestHost: Send + Sync {
    fn direct_http<'a>(
        &'a self,
        _request: DirectHttpRequest<'a>,
    ) -> Option<NativeFuture<'a, DerivedHttpResponse>> {
        None
    }

    fn provider_state(&self) -> Option<&ProviderState> {
        None
    }

    /// None authorizes a cached observation only when the transaction's
    /// next recorded request proves that the observation is extra.
    fn try_execute_cached_observation(
        &self,
        request: Arc<dyn ProtocolMessage>,
        session: RequestSession,
        _prior_connection: Option<uuid::Uuid>,
    ) -> NativeFuture<'_, Option<Box<dyn ResponseDelivery>>> {
        Box::pin(async move { self.execute_in_session(request, session).await.map(Some) })
    }

    fn release_session(&self) {}

    /// Report a native command rejected before request admission. The host may
    /// identify the current Source command without claiming its exchange.
    fn reject_command<'a>(
        &'a self,
        command: RejectedCommand<'a>,
        _session: RequestSession,
    ) -> NativeFuture<'a, String> {
        Box::pin(async move { Ok(command.reason(None)) })
    }

    /// Execute within a provider-owned lifetime using a receipt from this connection.
    fn execute_in_session(
        &self,
        request: Arc<dyn ProtocolMessage>,
        session: RequestSession,
    ) -> NativeFuture<'_, Box<dyn ResponseDelivery>> {
        Box::pin(async move {
            anyhow::ensure!(
                session.after.is_none(),
                "native request session is unavailable"
            );
            self.execute(request).await
        })
    }
    /// Cover the sealed end of a single-statement transaction using the
    /// successful autocommit write receipt from this connection.
    fn complete_autocommit(
        &self,
        _request: Arc<dyn ProtocolMessage>,
        _after: ProtocolRef,
    ) -> NativeFuture<'_, ()> {
        Box::pin(async { anyhow::bail!("native autocommit completion is unavailable") })
    }
    /// Try an expected Source control before a protocol emits a safe local reply.
    /// Controls that close a local lifetime can restrict matching to the current head.
    fn try_execute_session_control(
        &self,
        _request: Arc<dyn ProtocolMessage>,
        _session: RequestSession,
        _wait_for_later_match: bool,
    ) -> NativeFuture<'_, Option<Box<dyn ResponseDelivery>>> {
        Box::pin(async { Ok(None) })
    }
    /// A local response is available only after an equivalent sealed prelude.
    fn try_execute_proven_session_control(
        &self,
        request: Arc<dyn ProtocolMessage>,
        session: RequestSession,
    ) -> NativeFuture<'_, Option<Box<dyn ResponseDelivery>>> {
        Box::pin(async move { self.execute_in_session(request, session).await.map(Some) })
    }
    /// Authorize a provisional native start without consuming a Source event.
    fn can_defer_transaction_start<'a>(
        &'a self,
        _request: &'a dyn ProtocolMessage,
    ) -> NativeFuture<'a, bool> {
        Box::pin(async { Ok(false) })
    }

    /// Inspect matching Source response metadata without claiming an execution.
    fn statement_metadata<'a>(
        &'a self,
        _template: &'a dyn ProtocolMessage,
        _session: &'a RequestSession,
        _wire_bytes: usize,
    ) -> NativeFuture<'a, Option<Arc<dyn MessageEncoder>>> {
        Box::pin(async { Ok(None) })
    }
    fn event_session(&self) -> bool {
        false
    }
    /// Prefer a scheduled matching request over a provider's exact local observation.
    fn try_execute_driver_observation(
        &self,
        _request: Arc<dyn ProtocolMessage>,
        _session: RequestSession,
    ) -> NativeFuture<'_, Option<Box<dyn ResponseDelivery>>> {
        Box::pin(async { anyhow::bail!("native driver observations are unavailable") })
    }
    /// Bind a stateful native session to one Source lane. A continuation must
    /// name a successful delivery retained on this physical connection.
    fn execute_bound(
        &self,
        _request: Arc<dyn ProtocolMessage>,
        _after: Option<ProtocolRef>,
    ) -> NativeFuture<'_, Box<dyn ResponseDelivery>> {
        Box::pin(async { anyhow::bail!("native session binding is unavailable") })
    }
    fn forget_anchor(&self, _reference: &ProtocolRef) {}
    /// Wait for an eligible finite Source message. Native session state selects
    /// anchors; the host authenticates them against this connection's receipts.
    fn next_message(
        &self,
        _anchors: Vec<ProtocolRef>,
    ) -> NativeFuture<'_, Box<dyn ResponseDelivery>> {
        Box::pin(async { anyhow::bail!("server messages are unavailable") })
    }

    /// Deliver an immediately available prefix of server messages together.
    /// A false result leaves the ordinary single-message path available.
    fn try_write_message_batch<'a>(
        &'a self,
        _anchors: &'a [ProtocolRef],
        _io: &'a mut dyn OutputIo,
        _framer: &'a mut dyn MessageBatchFramer,
    ) -> NativeFuture<'a, bool> {
        Box::pin(async { Ok(false) })
    }

    fn begin_input(&self) -> NativeFuture<'_, Box<dyn RequestInput>> {
        Box::pin(async { Ok(Box::new(()) as Box<dyn RequestInput>) })
    }
    fn accept_tls(
        &self,
        _io: Box<dyn ConnectionIo>,
        _alpn: Vec<Vec<u8>>,
    ) -> NativeFuture<'_, Box<dyn ConnectionIo>> {
        Box::pin(async { anyhow::bail!("server TLS is unavailable") })
    }
    fn execute(
        &self,
        request: Arc<dyn ProtocolMessage>,
    ) -> NativeFuture<'_, Box<dyn ResponseDelivery>>;

    /// Submit an ordinary request in physical wire order. The provider may
    /// poll several admissions concurrently and writes their replies in FIFO order.
    fn execute_fifo(
        &self,
        request: Arc<dyn ProtocolMessage>,
    ) -> NativeFuture<'_, Box<dyn ResponseDelivery>> {
        self.execute(request)
    }

    /// Match using the request arrival observed by the protocol driver, before
    /// reading its payload or waiting for host admission.
    fn execute_observed(
        &self,
        request: Arc<dyn ProtocolMessage>,
        _observed: chrono::DateTime<chrono::Utc>,
    ) -> NativeFuture<'_, Box<dyn ResponseDelivery>> {
        self.execute(request)
    }
}

/// Applies each server message's connection-local protocol framing using the
/// recorded anchor already authenticated on this connection by the host.
pub trait MessageBatchFramer: Send {
    fn frame_message(&mut self, anchor: &ProtocolRef, bytes: Bytes) -> Result<Bytes>;
}

pub struct RejectedCommand<'a> {
    pub protocol_name: &'static str,
    pub received: &'a str,
    pub observation: Vec<u8>,
}

impl RejectedCommand<'_> {
    pub fn reason(&self, expected: Option<&str>) -> String {
        let Self {
            protocol_name,
            received,
            ..
        } = self;
        match expected {
            Some(expected) if expected != *received => {
                format!(
                    "{protocol_name} command mismatch: expected {expected}, received {received}"
                )
            }
            Some(expected) => {
                format!(
                    "{protocol_name} command unavailable in Replay: expected {expected}, received {received}"
                )
            }
            None => {
                format!("{protocol_name} received {received} with no matching recorded command")
            }
        }
    }
}

/// A live request retains its original I/O ownership until its parser or delivery ends.
pub trait RequestInput: Send {}
impl RequestInput for () {}

pub trait ResponseFramer: Send {
    /// Source delivered a header boundary before the terminal response.
    fn prepare_streamed_output(
        &mut self,
        output: Box<dyn crate::output::OutputStream>,
    ) -> Result<Box<dyn crate::output::OutputStream>> {
        self.prepare_output(output)
    }

    /// Prepare session-local encoding and logical boundaries before shared delivery.
    fn prepare_output(
        &mut self,
        output: Box<dyn crate::output::OutputStream>,
    ) -> Result<Box<dyn crate::output::OutputStream>> {
        Ok(output)
    }

    fn frame(&mut self, response: Bytes) -> Result<Bytes> {
        Ok(response)
    }

    /// Observe a recorded process-stop boundary in the response plan.
    fn target_stopped(&mut self) {}

    fn wait_for_client_close(&mut self) -> NativeFuture<'_, ()> {
        Box::pin(async { anyhow::bail!("native connection cannot observe client termination") })
    }
}

/// The host retains response bytes, claims and delivery receipts. Native framing
/// may adjust session metadata before the host performs the actual write/flush.
pub trait ResponseDelivery: Send {
    /// Wait for Source output admission without borrowing the physical writer.
    fn ready(&mut self) -> NativeFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
    /// Protocol session state can retain this receipt as an emission anchor.
    fn retain_as_anchor(&mut self) {}
    fn reference(&self) -> Option<ProtocolRef> {
        None
    }
    /// The selected control, for committing connection-local names after delivery.
    fn selected_control(&self) -> Option<&dyn ProtocolMessage> {
        None
    }
    /// Whether the selected Source exchange continues or closes a native lifetime.
    fn session_step(&self) -> Option<&ReplaySessionStep> {
        None
    }

    fn write<'a>(
        self: Box<Self>,
        io: &'a mut dyn OutputIo,
        framer: &'a mut dyn ResponseFramer,
    ) -> NativeFuture<'a, ()>;
}

/// Source slot roles supplied by a protocol after inspecting a complete scope.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplaySessionStep {
    Optional,
    Unverified,
    InTransaction,
    Start,
    ImplicitStart,
    AutocommitWrite,
    AutocommitCommit { after: ProtocolRef },
    Continue { after: ProtocolRef, end: bool },
    ReadOnlyEnd { after: ProtocolRef },
}

/// A protocol provider's proof for a complete, non-business Source operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverPrelude {
    MysqlSqlalchemyPymysql,
    MysqlIdleMetadataRollback,
    MysqlPostTransactionIdleRollback,
    MysqlTransactionBegin,
    MysqlReadOnlyTransactionEnd,
}

/// A recorded protocol disposition indexed by its original admission sequence.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct SessionDecision {
    pub sequence: u64,
    pub step: Option<ReplaySessionStep>,
    pub driver_prelude: Option<DriverPrelude>,
}

#[derive(Default)]
pub struct EventSessionPreparation {
    pub steps: std::collections::BTreeMap<usize, ReplaySessionStep>,
    pub driver_prelude: std::collections::BTreeMap<usize, DriverPrelude>,
}

/// Preview a connection-local control without committing speculative matches.
pub trait ControlPreview: Send + Sync {
    fn accepts(&self, source: &dyn ProtocolMessage, target: &dyn ProtocolMessage) -> bool;
}

/// A Target request's admissible start and actual preceding delivery.
#[derive(Clone, Default)]
pub struct RequestSession {
    pub control: Option<Arc<dyn ControlPreview>>,
    pub can_start: bool,
    pub after: Option<ProtocolRef>,
    pub autocommit: bool,
    pub autocommit_completion: bool,
    pub implicit_start_pending: bool,
    pub read_only_end_alternative: Option<Arc<dyn ProtocolMessage>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Read,
    Write,
    Session,
    Unknown,
}

impl Operation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Session => "session",
            Self::Unknown => "unknown",
        }
    }
}

/// An admitted capture retains its original ownership until completion. Dropping
/// an unfinished exchange leaves an incomplete obligation with the host.
pub trait CaptureExchange: Send {
    fn dependency_id(&self) -> Option<u64> {
        None
    }
    fn prepare_output(
        &self,
        output: traffic_model::trace::OutputKind,
    ) -> Result<Box<dyn CaptureOutput>>;
    fn supports_staged_output(&self) -> bool {
        false
    }
    /// Publish fully observed content before acquiring its physical output receipt.
    fn stage_output(
        self: Box<Self>,
        _event: CaptureSnapshot,
        _output: traffic_model::trace::OutputKind,
    ) -> NativeFuture<'static, Box<dyn CaptureOutput>> {
        Box::pin(async { anyhow::bail!("staged capture output is unavailable") })
    }
    fn complete(self: Box<Self>, event: CaptureSnapshot) -> NativeFuture<'static, ()>;
}

pub trait CaptureOutput: Send {
    fn commit(self: Box<Self>);

    /// Cancel a staged notification when the closed peer accepted no bytes.
    fn cancel_unwritten_notification(self: Box<Self>) -> Result<()> {
        anyhow::bail!("capture output cannot cancel an unwritten notification")
    }
}

#[derive(Clone, Default)]
pub struct CaptureTransport {
    pub termination: crate::transport::ConnectionTermination,
    pub client: Option<crate::transport::ConnectionControl>,
    pub upstream: Option<crate::transport::ConnectionControl>,
}

pub trait CaptureHost: Send + Sync {
    /// A managed Source has installed the observation adapter for SQL commands.
    fn requires_sql_command_observation(&self) -> bool {
        false
    }

    /// Apply the recording workflow's policy before admitting a business request.
    fn validate_request_observation(
        &self,
        _observation: Option<&traffic_model::observation::RequestObservation>,
    ) -> Result<()> {
        Ok(())
    }

    /// A provider could not establish the required application correlation.
    fn request_observation_failed(&self, _error: &anyhow::Error) {}

    fn connection_id(&self) -> uuid::Uuid {
        uuid::Uuid::new_v4()
    }

    fn begin_message(
        &self,
        _event: &CaptureSnapshot,
    ) -> NativeFuture<'_, Option<Box<dyn CaptureExchange>>> {
        Box::pin(async { anyhow::bail!("server message capture is unavailable") })
    }

    fn transport(&self) -> CaptureTransport {
        CaptureTransport::default()
    }
    fn accept_tls(
        &self,
        _io: Box<dyn ConnectionIo>,
        _alpn: Vec<Vec<u8>>,
    ) -> NativeFuture<'_, Box<dyn ConnectionIo>> {
        Box::pin(async { anyhow::bail!("recording TLS is unavailable") })
    }
    fn begin(
        &self,
        reference: ProtocolRef,
        operation: Operation,
    ) -> NativeFuture<'_, Option<Box<dyn CaptureExchange>>>;

    fn begin_observed(
        &self,
        reference: ProtocolRef,
        operation: Operation,
        _observation: Option<traffic_model::observation::RequestObservation>,
    ) -> NativeFuture<'_, Option<Box<dyn CaptureExchange>>> {
        self.begin(reference, operation)
    }

    fn omit_builtin_maintenance(&self, _operation: Operation) -> bool {
        false
    }

    fn builtin_maintenance_failed(&self, _name: &'static str) {}

    fn observe(&self, event: CaptureSnapshot) -> NativeFuture<'_, ()>;
}

/// A recognized control skips recorded admission only while its protocol facts
/// can prove the locally reproducible reply. An interrupted or different
/// reply invalidates capture because its original sequence was not retained.
pub struct BuiltinMaintenance {
    host: Option<Arc<dyn CaptureHost>>,
    name: &'static str,
}

impl BuiltinMaintenance {
    pub fn begin(
        host: &Arc<dyn CaptureHost>,
        operation: Operation,
        name: &'static str,
    ) -> Option<Self> {
        host.omit_builtin_maintenance(operation).then(|| Self {
            host: Some(host.clone()),
            name,
        })
    }

    pub fn finish(mut self, canonical_reply: bool) {
        if canonical_reply {
            self.host = None;
        }
    }
}

impl Drop for BuiltinMaintenance {
    fn drop(&mut self) {
        if let Some(host) = &self.host {
            host.builtin_maintenance_failed(self.name);
        }
    }
}

pub trait TlsServer: std::fmt::Debug + Send + Sync {
    fn accept(
        &self,
        io: Box<dyn ConnectionIo>,
        host: String,
        alpn: Vec<Vec<u8>>,
    ) -> NativeFuture<'_, Box<dyn ConnectionIo>>;
}

/// Protocol-owned framing, correlation and session state. The host owns access
/// admission, capture lifetime, attribution, persistence and cancellation.
pub trait CaptureSession: Send {
    fn run(
        self: Box<Self>,
        client: Box<dyn ConnectionIo>,
        upstream: Box<dyn ConnectionIo>,
        host: Arc<dyn CaptureHost>,
    ) -> NativeFuture<'static, ()>;
}

/// Installed with the native codec at application startup. A new protocol
/// supplies this capability without extending host enums or state layouts.
pub trait NativeProtocol: Send + Sync {
    /// Only providers with cross-exchange semantics opt in. Ordinary messages
    /// continue to load independently, including large streams of server emissions.
    fn prepare_replay_scope(
        &self,
        _scope: traffic_model::attribution::DependencyScope,
        _records: &[(usize, &Value)],
    ) -> Result<std::collections::BTreeMap<usize, ReplaySessionStep>> {
        Ok(Default::default())
    }
    /// Prepare native continuity for a complete strict Source session.
    fn prepare_event_session(
        &self,
        records: &[(usize, &Value)],
    ) -> Result<EventSessionPreparation> {
        Ok(EventSessionPreparation {
            steps: self.prepare_replay_scope(
                traffic_model::attribution::DependencyScope::Startup,
                records,
            )?,
            ..Default::default()
        })
    }
    fn has_replay_scope(&self) -> bool {
        false
    }
    /// Refine a sealed start and terminal continuation with no competing
    /// requests across the write and its completion.
    fn proves_legacy_autocommit_pair(&self, _write: &Value, _commit: &Value) -> bool {
        false
    }
    fn decode_evidence(
        &self,
        _event: &Value,
        _payload: &[u8],
        _side: crate::evidence::MessageSide,
    ) -> Result<crate::evidence::MessageEvidence> {
        anyhow::bail!("native evidence decoding is unavailable")
    }
    fn report_semantics(&self) -> &'static str {
        "native-reference/v1"
    }
    fn report_summary(&self, exchange: &RecordedExchange) -> Result<Value> {
        Ok(
            serde_json::json!({"protocol_ref":exchange.reference,"target":exchange.endpoint,"lane":exchange.lane}),
        )
    }

    fn recorded_exchange(&self, event: &Value) -> Result<Option<RecordedExchange>>;

    fn defers_recorded_response(&self) -> bool {
        false
    }

    /// Construct a matching exchange with an authenticated deferred response.
    fn recorded_request_with_stored_response(
        &self,
        _request: &Value,
        _response: Arc<dyn MessageEncoder>,
    ) -> Result<RecordedExchange> {
        anyhow::bail!("stored responses are unavailable for this protocol")
    }

    /// Decode a deferred Session response from the envelope and response fields.
    /// The request has already been projected for matching.
    fn session_response_decoder(&self) -> Option<SessionResponseDecoder> {
        None
    }

    /// Prepare only the routing and timing of a server emission. Metadata has
    /// no request or response body. Providers may use the ordinary eager path.
    fn recorded_emission(
        &self,
        _metadata: &Value,
        _response: Arc<dyn MessageEncoder>,
    ) -> Result<Option<RecordedExchange>> {
        Ok(None)
    }
    fn recorded_emission_structure(&self, _metadata: &Value) -> Option<Value> {
        None
    }
    /// Optional decoder for an admitted server emission stored as a single
    /// native response body. Routing and timing were validated at registration.
    fn emission_body_decoder(&self) -> Option<EmissionBodyDecoder> {
        None
    }
    fn recorded_exchange_with_secrets(
        &self,
        event: &Value,
        _secrets: &dyn crate::evidence::EvidenceSecrets,
    ) -> Result<Option<RecordedExchange>> {
        self.recorded_exchange(event)
    }
    /// Decode a native exchange whose delivery is governed by a whole Source session.
    fn recorded_session_exchange(
        &self,
        event: &Value,
        secrets: &dyn crate::evidence::EvidenceSecrets,
    ) -> Result<Option<RecordedExchange>> {
        self.recorded_exchange_with_secrets(event, secrets)
    }
    /// Replay can skip reading an entire event for listener discovery only
    /// when this projection of its proof selector matches an indexed endpoint.
    /// Omit the projection for protocols that need the full native record.
    fn indexed_endpoint(&self, _selector: &Value) -> Option<crate::evidence::index::IndexEndpoint> {
        None
    }
    fn recorded_protocol(&self, _event: &Value) -> Result<Option<crate::ProtocolId>> {
        Ok(None)
    }
    fn recorded_endpoint(&self, event: &Value) -> Result<Option<Endpoint>> {
        Ok(self
            .recorded_exchange(event)?
            .map(|exchange| exchange.endpoint))
    }
    fn server_session(&self, info: ConnectionInfo) -> Result<Box<dyn ServerSession>>;
    fn capture_session(&self, info: ConnectionInfo) -> Result<Box<dyn CaptureSession>>;
}
