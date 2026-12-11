//! Shared finite inventory for protocol-projected dependency exchanges.
use std::{
    borrow::Cow,
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use traffic_model::{
    observation::RequestScope,
    recording::{CaptureMetadata, ProtocolRef},
};
use traffic_protocol::{
    ProtocolId,
    connection::{Endpoint, RecordedExchange, ReplaySessionStep, RequestSession},
    message::{MessageEncoder, ProjectedMessage, ProtocolMessage},
};
use uuid::Uuid;

mod session_admission;
mod statement_metadata;
use session_admission::accepts_session;
mod request_order;
mod selection;
pub use request_order::REQUEST_MATCH_GRACE;
use request_order::compare_request;
mod sessions;
pub use sessions::SessionBindings;
mod stream;
pub use stream::ExchangeEntries;

use crate::{
    Barrier, ClaimKind, ClaimTicket, Finish, Lifecycle, PublishedMessageBatch,
    ReplayExchangeStatus, ReplaySource,
    command::{CommandExchangeScope, PreferredMatch, preferred_match_indexed_with_priority},
    index::{
        CandidateCursor, CandidateIndex, CaseMembership, LaneIndex, LaneKey, LaneOwner,
        ScopePartition,
    },
    rules::{ExactRules, RuleRuntime},
};

mod concurrent_read;
mod early_read;
mod fifo_reply;
mod pending_read;
mod read_witness;
mod stalled_read;
mod task_bindings;
use crate::early_reply::EarlyReply;
pub use early_read::AdmittedRead;
use read_witness::ReadWitnesses;
use stalled_read::CompletedRequests;

#[derive(Debug, Clone)]
pub struct SourceContext {
    pub source: ReplaySource,
    pub case_id: Option<String>,
    pub position: u64,
    pub capture: Option<CaptureMetadata>,
}

pub struct ExchangeRules<R: RuleRuntime = ExactRules> {
    pub request: R::Bindings,
    pub response: R::Bindings,
    pub delivery: R::Delivery,
}

/// Prepared messages and the immutable key used to index the request.
pub struct IndexedMessages<R: RuleRuntime> {
    request: Option<R::Prepared>,
    response: Option<R::Prepared>,
    structure: Vec<u8>,
    request_fingerprint: Option<[u8; 32]>,
    concurrent_read: std::sync::OnceLock<bool>,
}

impl<R: RuleRuntime> IndexedMessages<R> {
    pub fn new((request, response): (Option<R::Prepared>, Option<R::Prepared>)) -> Result<Self> {
        let structure = request
            .as_ref()
            .map(|request| serde_json::to_vec(R::indexed_structure(request)))
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            request,
            response,
            structure,
            request_fingerprint: None,
            concurrent_read: Default::default(),
        })
    }

    /// Prepare the duplicate history key off the live inventory lock.
    pub fn prepare_streaming_request_fingerprint(
        &mut self,
        native: &RecordedExchange,
        step: Option<&ReplaySessionStep>,
    ) {
        let Some(request) = self.request.as_ref() else {
            return;
        };
        let eligible = match step {
            None => true,
            Some(ReplaySessionStep::ImplicitStart) => *self.concurrent_read.get_or_init(|| {
                native
                    .request()
                    .is_some_and(ProtocolMessage::replay_is_concurrent_read)
            }),
            _ => false,
        };
        if eligible && let Some(projection) = R::projection(request) {
            let serialized = std::ptr::eq(&projection.structure, R::indexed_structure(request))
                .then_some(self.structure.as_slice());
            self.request_fingerprint =
                Some(stalled_read::request_fingerprint(projection, serialized));
        }
    }
}

pub struct PreparedExchange<R: RuleRuntime = ExactRules> {
    pub index: usize,
    pub protocol: ProtocolId,
    pub native: RecordedExchange,
    pub source: SourceContext,
    pub request: Option<R::Prepared>,
    pub response: Option<R::Prepared>,
    pub delivery: R::Delivery,
    pub status: ReplayExchangeStatus,
    pub session_step: Option<ReplaySessionStep>,
    /// Immediately preceding native admission in the sealed Source stream.
    pub previous_stream_input: Option<u64>,
    lane_id: Uuid,
    request_fingerprint: Option<[u8; 32]>,
    concurrent_read: std::sync::OnceLock<bool>,
}

impl<R: RuleRuntime> std::fmt::Debug for PreparedExchange<R> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedExchange")
            .field("protocol", &self.protocol)
            .field("index", &self.index)
            .field("status", &self.status)
            .finish()
    }
}

impl<R: RuleRuntime> CommandExchangeScope for PreparedExchange<R> {
    fn source(&self) -> ReplaySource {
        self.source.source
    }
    fn case_id(&self) -> Option<&str> {
        self.source.case_id.as_deref()
    }
    fn connection_id(&self) -> Uuid {
        self.lane_id
    }
    fn sequence(&self) -> u64 {
        self.source.position
    }
    fn command(&self) -> &str {
        ""
    }
    fn is_available(&self) -> bool {
        self.status.is_available()
    }
    fn is_consumed(&self) -> bool {
        self.status.is_consumed()
    }
    fn preserves_connection_order(&self) -> bool {
        self.native.lane.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CandidateKey {
    scope: ScopePartition,
    observation_scope: Option<RequestScope>,
    task: Option<Uuid>,
    protocol: ProtocolId,
    endpoint: Endpoint,
    structure: Vec<u8>,
}

type LaneIdentity = (ScopePartition, ProtocolId, Endpoint, String);

pub struct ExchangeInventory<R: RuleRuntime = ExactRules> {
    pub exchanges: ExchangeEntries<R>,
    pub lifecycle: Lifecycle,
    pub sessions: SessionBindings,
    candidates: CandidateIndex<CandidateKey>,
    lanes: LaneIndex,
    read_witnesses: ReadWitnesses,
    completed_requests: CompletedRequests,
    lane_ids: HashMap<LaneIdentity, Uuid>,
    cases: CaseMembership,
    references: BTreeMap<String, BTreeMap<ProtocolRef, Option<usize>>>,
    emissions: BTreeMap<ProtocolRef, Vec<usize>>,
    transaction_starts: BTreeSet<usize>,
    tasks: task_bindings::TaskBindings,
}

impl<R: RuleRuntime> Default for ExchangeRules<R> {
    fn default() -> Self {
        Self {
            request: Default::default(),
            response: Default::default(),
            delivery: Default::default(),
        }
    }
}
impl<R: RuleRuntime> Default for ExchangeInventory<R> {
    fn default() -> Self {
        Self {
            exchanges: Default::default(),
            lifecycle: Default::default(),
            sessions: Default::default(),
            candidates: Default::default(),
            lanes: Default::default(),
            read_witnesses: Default::default(),
            completed_requests: Default::default(),
            lane_ids: Default::default(),
            cases: Default::default(),
            references: Default::default(),
            emissions: Default::default(),
            transaction_starts: Default::default(),
            tasks: Default::default(),
        }
    }
}
impl<R: RuleRuntime> std::fmt::Debug for ExchangeInventory<R> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExchangeInventory")
            .field("exchanges", &self.exchanges.len())
            .finish()
    }
}

pub struct SelectedExchange<C = bool> {
    pub index: usize,
    pub comparison: C,
    /// Cost used to arbitrate an optimistic head claim. Early delivery bypasses arbitration.
    pub new_mappings: usize,
    exact_form: ExactRequestForm,
}

#[derive(Default, PartialEq, Eq)]
enum ExactRequestForm {
    #[default]
    None,
    Primary,
    Alternate,
}

pub enum Selection<C = bool> {
    Matched(Box<SelectedExchange<C>>),
    /// A later Source request matches without the head's proposed identity mappings.
    PreferLater {
        current: Box<SelectedExchange<C>>,
        later: usize,
    },
    LaneBlocked {
        candidate: usize,
        blocker: usize,
    },
    SessionUnverified,
    NotFound,
}

pub struct EarlyReplyClaim {
    index: usize,
    reply: EarlyReply,
}

impl EarlyReplyClaim {
    pub fn source_head(&self) -> u64 {
        self.reply.head.sequence
    }
}

pub struct MatchContext<'a, R: RuleRuntime = ExactRules> {
    pub protocol: ProtocolId,
    pub endpoint: &'a Endpoint,
    pub active_case: Option<&'a str>,
    pub request: &'a dyn ProtocolMessage,
    pub request_projection: Option<&'a ProjectedMessage>,
    pub session: Option<Uuid>,
    pub lane: Option<&'a str>,
    pub request_session: Option<&'a RequestSession>,
    pub metadata: &'a R::Metadata,
}

struct RequestForm<'a> {
    message: &'a dyn ProtocolMessage,
    projection: Cow<'a, ProjectedMessage>,
}

impl<'a> RequestForm<'a> {
    fn new(message: &'a dyn ProtocolMessage) -> Result<Self> {
        Ok(Self {
            message,
            projection: Cow::Owned(message.project()?),
        })
    }

    fn compare<R: RuleRuntime>(
        &self,
        prepared: &R::Prepared,
        context: R::Context,
        metadata: &R::Metadata,
    ) -> Result<R::Comparison> {
        R::compare_projected(prepared, self.message, &self.projection, context, metadata)
    }
}

struct RequestForms<'a> {
    observation_scope: Option<RequestScope>,
    task: Option<Uuid>,
    task_bindings: &'a task_bindings::TaskBindings,
    primary: RequestForm<'a>,
    read_only_end_alternative: Option<RequestForm<'a>>,
    exact_alternative: Option<RequestForm<'a>>,
}

impl<'a> RequestForms<'a> {
    fn new(
        request: &'a dyn ProtocolMessage,
        session: Option<&'a RequestSession>,
        projection: Option<&'a ProjectedMessage>,
        task_bindings: &'a task_bindings::TaskBindings,
    ) -> Result<Self> {
        Ok(Self {
            observation_scope: request
                .request_observation()
                .map(|observation| observation.scope),
            task: task_bindings.target_task(request.request_observation()),
            task_bindings,
            primary: match projection {
                Some(projected) => RequestForm {
                    message: request,
                    projection: Cow::Borrowed(projected),
                },
                None => RequestForm::new(request)?,
            },
            read_only_end_alternative: session
                .and_then(|session| session.read_only_end_alternative.as_deref())
                .map(RequestForm::new)
                .transpose()?,
            exact_alternative: request
                .exact_request_alternative()
                .map(RequestForm::new)
                .transpose()?,
        })
    }

    fn matching<R: RuleRuntime>(
        &self,
        prepared: &R::Prepared,
        exchange: &PreparedExchange<R>,
    ) -> Result<Option<&RequestForm<'a>>> {
        let observation = exchange
            .native
            .request()
            .and_then(ProtocolMessage::request_observation);
        if self.observation_scope != observation.map(|meta| meta.scope)
            || self.task != self.task_bindings.source_task(observation)
        {
            return Ok(None);
        }
        let structure = R::structure(prepared);
        if self.primary.projection.structure == *structure {
            return Ok(Some(&self.primary));
        }
        if let Some(form) = &self.read_only_end_alternative
            && matches!(
                exchange.session_step,
                Some(ReplaySessionStep::ReadOnlyEnd { .. })
            )
            && form.projection.structure == *structure
        {
            return Ok(Some(form));
        }
        if let Some(form) = &self.exact_alternative
            && (form.projection.structure == *structure
                || R::allows_deferred_structure(prepared, &form.projection.structure))
        {
            let source = exchange
                .native
                .request()
                .context("alternate request has no Source request")?
                .project()?;
            let exact = source.exactly_matches(&form.projection);
            if exact || R::allows_deferred_alternative(prepared, &source, &form.projection) {
                return Ok(Some(form));
            }
        }
        Ok(
            R::allows_deferred_structure(prepared, &self.primary.projection.structure)
                .then_some(&self.primary),
        )
    }
}

impl<R: RuleRuntime> ExchangeInventory<R> {
    pub fn register(
        &mut self,
        protocol: ProtocolId,
        native: RecordedExchange,
        source: SourceContext,
        rules: ExchangeRules<R>,
    ) -> Result<usize> {
        let request = native
            .request()
            .map(|request| R::prepare(request, &rules.request))
            .transpose()?;
        let response = native
            .response
            .stored()
            .is_none()
            .then(|| R::prepare(native.response.as_ref(), &rules.response))
            .transpose()?;
        self.register_prepared(
            protocol,
            native,
            source,
            rules.delivery,
            (request, response),
        )
    }

    pub fn register_prepared(
        &mut self,
        protocol: ProtocolId,
        native: RecordedExchange,
        source: SourceContext,
        delivery: R::Delivery,
        messages: (Option<R::Prepared>, Option<R::Prepared>),
    ) -> Result<usize> {
        self.register_indexed(
            protocol,
            native,
            source,
            delivery,
            IndexedMessages::new(messages)?,
        )
    }

    pub fn register_indexed(
        &mut self,
        protocol: ProtocolId,
        native: RecordedExchange,
        mut source: SourceContext,
        delivery: R::Delivery,
        IndexedMessages {
            request,
            response,
            structure,
            request_fingerprint,
            concurrent_read,
        }: IndexedMessages<R>,
    ) -> Result<usize> {
        ensure!(
            native.reference.protocol() == protocol.as_str(),
            "native reference protocol changed"
        );
        ensure!(
            source.source != ReplaySource::Case || source.case_id.is_some(),
            "Case exchange has no owner"
        );
        let index = self.exchanges.assign_position(&mut source)?;
        let scope = ScopePartition::new(source.source, source.case_id.as_deref());
        let lane_id = native
            .lane
            .as_ref()
            .map(|lane| {
                *self
                    .lane_ids
                    .entry((
                        scope.clone(),
                        protocol,
                        native.endpoint.clone(),
                        lane.clone(),
                    ))
                    .or_insert_with(Uuid::new_v4)
            })
            .unwrap_or_else(Uuid::new_v4);
        let key = CandidateKey {
            scope,
            observation_scope: native.observation_scope(),
            task: self.tasks.source_task(
                native
                    .request()
                    .and_then(ProtocolMessage::request_observation),
            ),
            protocol,
            endpoint: native.endpoint.clone(),
            structure,
        };
        if native.lane.is_some() && request.is_some() {
            self.lanes.register(
                LaneKey {
                    owner: LaneOwner::new(source.source),
                    case: source.case_id.clone(),
                    connection: lane_id,
                },
                source.position,
                index,
            );
        }
        if request.is_some() {
            self.candidates.register(key, index);
        }
        self.cases
            .register(source.source, source.case_id.as_deref(), index);
        if source.source == ReplaySource::Case {
            let case = source.case_id.as_ref().expect("Case owner validated");
            self.references
                .entry(case.clone())
                .or_default()
                .entry(native.reference.clone())
                .and_modify(|slot| *slot = None)
                .or_insert(Some(index));
        }
        if let traffic_protocol::connection::RecordedInput::Emission { after, .. } = &native.input {
            ensure!(
                after.protocol() == protocol.as_str(),
                "native emission anchor changed protocol"
            );
            self.emissions.entry(after.clone()).or_default().push(index);
        }
        self.exchanges.push(PreparedExchange {
            index,
            protocol,
            native,
            source,
            request,
            response,
            delivery,
            status: ReplayExchangeStatus::Available,
            session_step: None,
            previous_stream_input: None,
            lane_id,
            request_fingerprint,
            concurrent_read,
        });
        Ok(index)
    }

    pub fn seal(&mut self) {
        self.candidates.seal();
        self.cases.seal();
    }

    pub fn set_session_step(&mut self, index: usize, step: Option<ReplaySessionStep>) {
        if matches!(
            step,
            Some(ReplaySessionStep::Start | ReplaySessionStep::ImplicitStart)
        ) {
            self.transaction_starts.insert(index);
        } else {
            self.transaction_starts.remove(&index);
        }
        self.exchanges[index].session_step = step;
    }

    pub fn can_defer_transaction_start(
        &self,
        protocol: ProtocolId,
        endpoint: &Endpoint,
        request: &dyn ProtocolMessage,
        head: crate::SourceEvent,
    ) -> bool {
        if self.independent_request_at_head(protocol, endpoint, request) {
            return false;
        }
        self.transaction_starts
            .iter()
            .filter_map(|&index| {
                let exchange = &self.exchanges[index];
                let capture = exchange.source.capture.as_ref()?;
                (capture.semantic_required
                    && capture.sequence >= head.sequence
                    && exchange.source.source.is_run_owned()
                    && exchange.protocol == protocol
                    && exchange.native.endpoint == *endpoint
                    && self
                        .lifecycle
                        .live_status(index, exchange.status)
                        .is_available()
                    && exchange
                        .native
                        .request()
                        .is_some_and(|recorded| request.same_session_identity(recorded)))
                .then_some((capture.sequence, exchange.session_step.as_ref()))
            })
            .min_by_key(|(sequence, _)| *sequence)
            .is_some_and(|(_, step)| step == Some(&ReplaySessionStep::ImplicitStart))
    }

    fn request_candidates(
        &self,
        context: &MatchContext<'_, R>,
        scope: ScopePartition,
        forms: &RequestForms<'_>,
    ) -> Result<CandidateCursor> {
        let lookup = |structure: &Value| -> Result<CandidateCursor> {
            let by_shape = |structure: &Value| -> Result<CandidateCursor> {
                Ok(self.candidates.lookup(&CandidateKey {
                    scope: scope.clone(),
                    observation_scope: forms.observation_scope,
                    task: forms.task,
                    protocol: context.protocol,
                    endpoint: context.endpoint.clone(),
                    structure: serde_json::to_vec(structure)?,
                }))
            };
            let exact = by_shape(structure)?;
            if self.lifecycle.sequence.is_session_trace()
                && let Some(relaxed) = R::deferred_lookup_structure(structure)
                && &relaxed != structure
            {
                return Ok(exact.merge(by_shape(&relaxed)?));
            }
            Ok(exact)
        };
        let primary = lookup(&forms.primary.projection.structure)?;
        let read_only = forms
            .read_only_end_alternative
            .as_ref()
            .map(|form| lookup(&form.projection.structure))
            .transpose()?;
        let exact = forms
            .exact_alternative
            .as_ref()
            .map(|form| lookup(&form.projection.structure))
            .transpose()?;
        match (read_only, exact) {
            (Some(read_only), Some(exact)) => Ok(primary.merge(read_only.merge(exact))),
            (Some(alternate), None) | (None, Some(alternate)) => Ok(primary.merge(alternate)),
            (None, None) => Ok(primary),
        }
    }

    pub fn case_members(&self, case: &str) -> Arc<[usize]> {
        self.cases.for_case(case)
    }

    pub fn resolve_reference(&self, case: &str, reference: &ProtocolRef) -> Result<Option<usize>> {
        let Some(index) = self
            .references
            .get(case)
            .and_then(|references| references.get(reference))
        else {
            return Ok(None);
        };
        index
            .map(Some)
            .context("native semantic reference is ambiguous in its Case inventory")
    }

    /// Inspect the unique eligible Source request at the live sequence heads.
    /// Rejected commands never claim or advance an exchange.
    pub fn expected_request(
        &self,
        protocol: ProtocolId,
        endpoint: &Endpoint,
        active_case: Option<&str>,
        session: &RequestSession,
    ) -> Option<&PreparedExchange<R>> {
        let expected = [
            self.lifecycle.sequence.expected_in(ReplaySource::Case),
            self.lifecycle.sequence.expected_in(ReplaySource::Startup),
        ];
        let mut eligible = expected
            .iter()
            .flatten()
            .flat_map(|indices| indices.iter())
            .map(|&index| &self.exchanges[index])
            .filter(|exchange| {
                let source = &exchange.source;
                (source.source.is_run_owned()
                    || source.source == ReplaySource::Case
                        && source.case_id.as_deref() == active_case)
                    && exchange.protocol == protocol
                    && &exchange.native.endpoint == endpoint
                    && self
                        .lifecycle
                        .live_status(exchange.index, exchange.status)
                        .is_available()
                    && self.sessions.accepts(
                        protocol,
                        endpoint,
                        exchange.native.lane.as_deref(),
                        None,
                    )
                    && accepts_session(exchange.session_step.as_ref(), Some(session))
                    && self.lane_blocker(exchange.index).is_none()
            });
        let exchange = eligible.next()?;
        eligible.next().is_none().then_some(exchange)
    }

    fn lane_blocker(&self, index: usize) -> Option<usize> {
        let session = self.lifecycle.sequence.is_session_trace();
        self.lanes.blocker(index, |prior| {
            let exchange = &self.exchanges[prior];
            let status = self.lifecycle.live_status(prior, exchange.status);
            // A whole-session trace records the actual admission and output
            // barriers even when Source storage uses the run-owned scope.
            !(session && status == ReplayExchangeStatus::Responding
                || Lifecycle::satisfies(status, exchange.source.source, Barrier::Admitted))
        })
    }

    fn source_lane_ready(&self, index: usize) -> bool {
        self.lane_blocker(index).is_none()
    }

    /// An early observation can wait only while a later compatible request
    /// remains possible. This preview does not bind lanes or commit value rules.
    pub fn may_follow_session_head(
        &self,
        context: &MatchContext<'_, R>,
        head: crate::SourceEvent,
        clocks: impl Fn(&PreparedExchange<R>) -> R::Context,
    ) -> Result<bool> {
        const PREVIEW_LIMIT: usize = 256;
        let include_head = head.kind == crate::EventKind::Request
            && self
                .lifecycle
                .sequence
                .expected_in(ReplaySource::Startup)
                .is_some_and(|expected| expected.is_empty());
        let session_trace = self.lifecycle.sequence.is_session_trace();
        let forms = RequestForms::new(
            context.request,
            context.request_session,
            context.request_projection,
            &self.tasks,
        )?;
        let candidates = self.request_candidates(context, ScopePartition::Run, &forms)?;
        for (position, index) in candidates.enumerate() {
            if position == PREVIEW_LIMIT {
                return Ok(true);
            }
            let exchange = &self.exchanges[index];
            let Some(prepared) = exchange.request.as_ref() else {
                continue;
            };
            let Some(request) = forms.matching(prepared, exchange)? else {
                continue;
            };
            let Some(capture) = &exchange.source.capture else {
                continue;
            };
            let lane = exchange.native.lane.as_deref();
            if capture.semantic_required
                && (capture.sequence > head.sequence
                    || include_head && capture.sequence == head.sequence)
                && self
                    .lifecycle
                    .live_status(index, exchange.status)
                    .is_available()
                && context.lane.is_none_or(|current| Some(current) == lane)
                && self.sessions.accepts(
                    exchange.protocol,
                    &exchange.native.endpoint,
                    lane,
                    context.session,
                )
                && accepts_session(exchange.session_step.as_ref(), context.request_session)
                && R::passed(&compare_request(
                    exchange,
                    prepared,
                    request,
                    context,
                    &clocks,
                    session_trace,
                )?)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Only provider-selected, actually delivered anchors may enter this path.
    /// Emissions never participate in Target request candidate selection.
    pub fn has_messages_after(&self, reference: &ProtocolRef) -> bool {
        self.emissions.contains_key(reference)
    }

    pub fn select_message(
        &self,
        protocol: ProtocolId,
        endpoint: &Endpoint,
        active_case: Option<&str>,
        anchors: &[ProtocolRef],
    ) -> Option<usize> {
        let select_scope = |source| {
            let matches = |index: &usize| {
                self.matches_message(*index, protocol, endpoint, active_case, anchors, source)
            };
            let position = |index: &usize| self.exchanges[*index].source.position;
            if let Some(expected) = self.lifecycle.sequence.expected_message_indices(source) {
                expected.filter(matches).min_by_key(position)
            } else {
                anchors
                    .iter()
                    .flat_map(|anchor| self.emissions.get(anchor).into_iter().flatten())
                    .copied()
                    .filter(matches)
                    .min_by_key(position)
            }
        };
        if !self.lifecycle.sequence.is_session_trace()
            && let Some(index) = select_scope(ReplaySource::Case)
        {
            return Some(index);
        }
        select_scope(ReplaySource::Startup)
    }

    /// Resolve one session batch member against the physical connection's
    /// already delivered subscription anchors.
    pub fn session_message_index(
        &self,
        dependency: u64,
        protocol: ProtocolId,
        endpoint: &Endpoint,
        anchors: &[ProtocolRef],
    ) -> Option<usize> {
        self.lifecycle
            .sequence
            .session_position(dependency)
            .filter(|&index| {
                self.matches_message(
                    index,
                    protocol,
                    endpoint,
                    None,
                    anchors,
                    ReplaySource::Startup,
                )
            })
    }

    fn matches_message(
        &self,
        index: usize,
        protocol: ProtocolId,
        endpoint: &Endpoint,
        active_case: Option<&str>,
        anchors: &[ProtocolRef],
        source: ReplaySource,
    ) -> bool {
        let exchange = &self.exchanges[index];
        let scope = &exchange.source;
        let owned = if source == ReplaySource::Case {
            scope.source == ReplaySource::Case && scope.case_id.as_deref() == active_case
        } else {
            scope.source.is_run_owned()
        };
        owned
            && exchange.protocol == protocol
            && exchange.native.endpoint == *endpoint
            && self
                .lifecycle
                .live_status(index, exchange.status)
                .is_available()
            && matches!(&exchange.native.input,
                traffic_protocol::connection::RecordedInput::Emission { after, .. }
                if anchors.contains(after))
    }

    /// Mark only receipt-confirmed members consumed. The batch path already
    /// validated semantic work before obtaining this receipt.
    pub fn complete_message_batch(&mut self, batch: &PublishedMessageBatch) -> Result<()> {
        ensure!(
            self.lifecycle.sequence.matches_message_batch(batch),
            "message batch belongs to a different sequence"
        );
        let positions = || {
            batch.dependencies().iter().map(|dependency| {
                self.lifecycle
                    .sequence
                    .session_position(*dependency)
                    .context("batch member is not bound to the native inventory")
            })
        };
        for index in positions() {
            let exchange = &self.exchanges[index?];
            ensure!(
                exchange.status.is_available()
                    && matches!(
                        exchange.native.input,
                        traffic_protocol::connection::RecordedInput::Emission { .. }
                    ),
                "batch member is not an available native emission"
            );
        }
        for index in positions() {
            self.exchanges[index?].status = ReplayExchangeStatus::Consumed;
        }
        if !batch.dependencies().is_empty() {
            self.lifecycle.notify_delivered_messages();
        }
        Ok(())
    }

    pub fn claim_bound(&mut self, index: usize, owner: Uuid) -> Result<ClaimTicket> {
        let exchange = &self.exchanges[index];
        let lane = exchange
            .native
            .lane
            .as_deref()
            .context("stateful native Source has no session lane")?;
        self.sessions
            .bind(exchange.protocol, &exchange.native.endpoint, lane, owner)?;
        self.claim(index)
    }

    /// A concurrent frontier advance can invalidate the preview before admission.
    /// In that case the request remains unclaimed and can be selected again.
    pub fn claim_early_reply(&mut self, claim: EarlyReplyClaim) -> Result<Option<ClaimTicket>> {
        let exchange = &mut self.exchanges[claim.index];
        let stalled_at = claim
            .reply
            .is_stalled_read()
            .then_some(claim.reply.head.sequence);
        tracing::debug!(
            head = claim.reply.head.sequence,
            dependency = claim.index,
            "reserve recorded early reply"
        );
        let ticket =
            self.lifecycle
                .claim_early_reply(claim.index, &mut exchange.status, claim.reply)?;
        if let Some(blocked_seq) = stalled_at
            && ticket.is_some()
        {
            tracing::info!(
                blocked_seq,
                reply_to_seq = claim.index,
                protocol = exchange.protocol.as_str(),
                "matched a pending duplicate request for early reply while the Source was stalled"
            );
        }
        Ok(ticket)
    }

    pub fn claim(&mut self, index: usize) -> Result<ClaimTicket> {
        let exchange = self
            .exchanges
            .get_mut(index)
            .context("native exchange position absent")?;
        self.lifecycle
            .claim(index, &mut exchange.status, ClaimKind::Response)
            .context("native exchange cannot be claimed")
    }

    pub fn finish<T>(
        &mut self,
        index: usize,
        ticket: &ClaimTicket,
        commit: impl FnOnce() -> Result<T>,
    ) -> Finish<T> {
        let result = self
            .lifecycle
            .finish(ticket, &mut self.exchanges[index].status, commit);
        if matches!(result, Finish::Committed(_)) && self.exchanges.is_streaming() {
            let exchange = &self.exchanges[index];
            self.read_witnesses.remember(exchange);
            let task = self.tasks.source_task(
                exchange
                    .native
                    .request()
                    .and_then(ProtocolMessage::request_observation),
            );
            self.completed_requests.remember(exchange, task);
        }
        result
    }

    pub fn fail(&mut self, index: usize, ticket: &ClaimTicket) {
        self.lifecycle
            .fail(ticket, &mut self.exchanges[index].status);
    }
}

#[cfg(test)]
mod tests;
