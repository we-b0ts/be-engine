//! Read a bounded upcoming window of the sealed Session in global Source order.
use super::{Session, TIMER_SCOPE, driver_event, locations::Locations};
use crate::replay::*;
use std::collections::{HashMap, VecDeque};
use std::iter::Peekable;
use traffic_model::trace::{CaptureEvent, OutputKind, RecordedEvent};
use traffic_protocol::connection::{DriverPrelude, ReplaySessionStep};
use traffic_recording_store::{
    session::ownership::CaseOwner,
    session_schedule::{self, SessionDecision},
    session_summary::SessionSummary,
    session_timeline::{self, SessionTimelineEvent},
    source::{FileStamp, RecordReader, RecordRef, RecordSource, RecordStream},
};
use traffic_replay::{EventKind, SequenceRuntime, SourceEvent, StreamEvent};

const LOW_WATER: usize = 256;
const BATCH_EVENTS: usize = 128;
const BATCH_BYTES: u64 = 8 * 1024 * 1024;
const MAX_ACTIVE_DEPENDENCIES: usize = 16_384;
const SOURCE_WORKERS: usize = 4;

mod transaction_tail;
use transaction_tail::{MAX_TAIL_EVENTS, TransactionTail};
pub(in crate::replay) mod ownership;
mod preparation;
mod schedule_continuation;
mod transaction_reproof;

type Tape<T> = Box<dyn Iterator<Item = Result<T>> + Send>;

pub(in crate::replay) struct Source {
    timeline: Tape<SessionTimelineEvent>,
    decisions: Peekable<Tape<SessionDecision>>,
    supplemental_preludes: BTreeMap<u64, DriverPrelude>,
    reproved_transactions: BTreeMap<u64, SessionDecision>,
    descriptor_tape: RecordStream,
    descriptors: Arc<RecordSource>,
    parallel_descriptors: Vec<Arc<RecordSource>>,
    displaced: Locations,
    active: HashMap<u64, Trace>,
    cancelled_starts: BTreeSet<u64>,
    pending_cancellations: HashMap<u64, u64>,
    unscheduled_admissions: BTreeSet<u64>,
    timer_anchors: BTreeMap<u64, Vec<timers::TimerAnchor>>,
    restored_mysql: BTreeMap<u64, String>,
    ownership: BTreeMap<u64, CaseOwner>,
    task_ownership: BTreeMap<Uuid, CaseOwner>,
    mandatory_count: usize,
    mandatory_seen: usize,
    stopped: bool,
    at: Option<u64>,
}

#[derive(Default)]
struct Trace {
    outputs: VecDeque<(u64, EventKind)>,
}

struct Admission {
    sequence: u64,
    reference: RecordRef,
    step: Option<ReplaySessionStep>,
    prelude: Option<DriverPrelude>,
    emission: bool,
    isolated_start: bool,
    restored_sql: Option<String>,
    owner: Option<CaseOwner>,
}

struct PreparedAdmission {
    admission: Admission,
    value: Value,
    stored_request: bool,
    exchange: Option<Box<traffic_engine_replay::replay::native::PreparedSourceExchange>>,
}

impl Admission {
    fn prepare(
        self,
        preparation: &preparation::Inputs,
        reader: Option<&Arc<RecordSource>>,
    ) -> Result<PreparedAdmission> {
        let independent = reader.map(|reader| reader.reference(self.reference.location.clone()));
        let reference = independent.as_ref().unwrap_or(&self.reference);
        let mut stored_request = false;
        let mut value = if self.prelude.is_some() || self.emission {
            reference.load_metadata()?
        } else {
            reference.load_session_dependency(|event_type| {
                stored_request = event_type
                    .and_then(|kind| preparation.providers.provider_for_event_type(kind))
                    .and_then(|entry| entry.provider.native_protocol())
                    .is_some_and(|protocol| protocol.defers_recorded_response());
                !stored_request
            })?
        };
        ensure!(
            value["capture"]["sequence"].as_u64() == Some(self.sequence)
                && value["capture"]["semantic_required"] == true,
            "Source dependency descriptor at sequence {} is not mandatory",
            self.sequence
        );
        if let Some(sql) = &self.restored_sql {
            ensure!(
                value["event_type"] == "mysql_exchange" && value["command"] == "COM_QUERY",
                "expected a recorded MySQL query"
            );
            value["sql"] = Value::String(sql.clone());
        }
        let owner = ownership::resolve(
            &value,
            &preparation.task_ownership,
            self.owner,
            self.sequence,
        )?;
        if let Some(owner) = owner {
            ensure!(
                self.prelude.is_none()
                    && !self.emission
                    && self.step != Some(ReplaySessionStep::Optional),
                "ownership correction at {} requires a mandatory Source request",
                self.sequence
            );
            ownership::apply(&mut value, owner, self.sequence)?;
        }
        use traffic_engine_replay::replay::native::SourcePayload;
        let exchange = if self.prelude.is_some() || self.emission && self.step.is_some() {
            None
        } else {
            let payload = if self.emission {
                Some(SourcePayload::Emission(reference.clone()))
            } else if stored_request {
                Some(SourcePayload::Request(reference.clone()))
            } else {
                None
            };
            let secrets =
                traffic_engine_replay::request_headers::SourceSecrets::new(&preparation.root);
            preparation
                .native
                .prepare_session(&value, &secrets, payload, self.step.as_ref())?
        };
        Ok(PreparedAdmission {
            admission: self,
            value,
            stored_request,
            exchange: exchange.map(Box::new),
        })
    }
}

struct Entry<A = Admission> {
    event: Option<StreamEvent>,
    admission: Option<A>,
}

struct Batch {
    entries: Vec<Entry>,
    end: Option<Result<(), (Option<u64>, anyhow::Error)>>,
    possible_commits: Vec<(usize, usize)>,
}

impl Source {
    pub(in crate::replay) fn open(
        root: &Path,
        summary: SessionSummary,
        mandatory_count: usize,
        timer_anchors: BTreeMap<u64, Vec<timers::TimerAnchor>>,
        reader: Arc<std::sync::Mutex<RecordReader>>,
    ) -> Result<(Self, StreamEvent)> {
        let mut timeline = Box::new(session_timeline::read_for_replay_with_anchors(
            root,
            timer_anchors.keys().copied().collect(),
        )?) as Tape<_>;
        let first = match timeline.next().transpose()? {
            Some(SessionTimelineEvent::Primary(event)) => driver_event(event),
            _ => anyhow::bail!("Session timeline does not start with Source launch"),
        };
        ensure!(
            first.kind == EventKind::SessionSourceStart,
            "Session timeline does not start with Source launch"
        );
        let path = root.join(traffic_recording_store::session::FILE);
        let descriptor_tape = RecordStream::open_for_replay(&path)?;
        let descriptors = RecordSource::new(&path, FileStamp::read_native(&path)?, reader);
        let workers = std::thread::available_parallelism()
            .map_or(1, |threads| threads.get().min(SOURCE_WORKERS));
        let parallel_descriptors = (1..workers)
            .map(|_| descriptors.independent_reader())
            .collect::<Result<Vec<_>>>()?;
        let decisions = Box::new(session_schedule::read_for_replay(root)?) as Tape<_>;
        let mut source = Self {
            timeline,
            decisions: decisions.peekable(),
            supplemental_preludes: BTreeMap::new(),
            reproved_transactions: BTreeMap::new(),
            descriptor_tape,
            descriptors,
            parallel_descriptors,
            displaced: Default::default(),
            active: Default::default(),
            cancelled_starts: summary.cancelled_output_starts.into_iter().collect(),
            pending_cancellations: Default::default(),
            unscheduled_admissions: summary.unscheduled_admissions.into_iter().collect(),
            timer_anchors,
            restored_mysql: BTreeMap::new(),
            ownership: BTreeMap::new(),
            task_ownership: BTreeMap::new(),
            mandatory_count,
            mandatory_seen: 0,
            stopped: false,
            at: Some(first.sequence),
        };
        source.validate_anchor(first)?;
        Ok((
            source,
            StreamEvent {
                source: first,
                receipt_start: None,
            },
        ))
    }

    fn locate(&mut self, sequence: u64, runtime: &SequenceRuntime) -> Result<RecordRef> {
        if let Some(location) = self.displaced.take(sequence)? {
            return Ok(self.descriptors.reference(location));
        }
        while let Some((candidate, location)) =
            self.descriptor_tape.next_session_reference_for_replay()?
        {
            if candidate == sequence {
                return Ok(self.descriptors.reference(location));
            }
            self.displaced.insert(candidate, location)?;
            ensure!(
                !runtime.failed(),
                "Session stopped before Source preparation completed"
            );
        }
        anyhow::bail!("Source dependency {sequence} has no compact descriptor")
    }

    fn decision(&mut self, sequence: u64) -> Result<Option<SessionDecision>> {
        let recorded = match self.decisions.peek() {
            Some(Ok(decision)) if decision.sequence > sequence => Ok(None),
            Some(Ok(decision)) if decision.sequence < sequence => {
                anyhow::bail!(
                    "Source scope decision {} has no matching admission",
                    decision.sequence
                )
            }
            Some(_) => self.decisions.next().transpose(),
            None => Ok(None),
        }?;
        let supplemental = self.supplemental_preludes.remove(&sequence);
        Ok(self
            .reproved_transactions
            .remove(&sequence)
            .or(recorded)
            .or_else(|| {
                supplemental.map(|proof| SessionDecision {
                    sequence,
                    step: None,
                    driver_prelude: Some(proof),
                })
            }))
    }

    fn validate_anchor(&mut self, event: SourceEvent) -> Result<()> {
        if let Some((&sequence, anchors)) = self.timer_anchors.first_key_value()
            && sequence <= event.sequence
        {
            ensure!(
                sequence == event.sequence
                    && anchors.iter().all(|anchor| anchor.accepts(event.kind)),
                "Replay timer anchors {anchors:?} do not match Source event {:?} at sequence {}",
                event.kind,
                event.sequence
            );
            self.timer_anchors.pop_first();
        }
        Ok(())
    }

    fn timer_anchor_on_dependency(
        &self,
        event: &RecordedEvent<CaptureEvent>,
    ) -> Option<StreamEvent> {
        // A timer can retain the Source clock position of an excluded wire event.
        let anchor = self
            .timer_anchors
            .first_key_value()
            .is_some_and(|(&sequence, _)| sequence == event.sequence);
        (anchor && event.event.dependency_sequence().is_some()).then_some(StreamEvent {
            source: SourceEvent {
                sequence: event.sequence,
                offset_micros: event.offset_micros,
                dependency_sequence: 0,
                kind: EventKind::TimerAnchor,
            },
            receipt_start: None,
        })
    }

    fn dependency(
        &mut self,
        event: RecordedEvent<CaptureEvent>,
        runtime: &SequenceRuntime,
    ) -> Result<Option<Entry>> {
        let Some(dependency) = event.event.dependency_sequence() else {
            return Ok(None);
        };
        let mut admission = None;
        let (kind, receipt_start) = match event.event {
            CaptureEvent::Started { .. } | CaptureEvent::MessageStarted { .. } => {
                ensure!(
                    dependency == event.sequence,
                    "Source dependency admission is out of order"
                );
                let decision = self.decision(dependency)?;
                if self.unscheduled_admissions.remove(&dependency) {
                    ensure!(
                        decision.is_none(),
                        "excluded Source observation has a scope decision"
                    );
                    return Ok(None);
                }
                let (step, prelude) = decision.map_or((None, None), |decision| {
                    (decision.step, decision.driver_prelude)
                });
                let emission = matches!(event.event, CaptureEvent::MessageStarted { .. });
                let owner = ownership::take(&mut self.ownership, dependency)?;
                ensure!(
                    owner.is_none() || !self.stopped,
                    "ownership correction at {dependency} follows Source stop"
                );
                let reference = self.locate(dependency, runtime)?;
                self.mandatory_seen += 1;
                admission = (!self.stopped).then_some(Admission {
                    restored_sql: self.restored_mysql.remove(&dependency),
                    sequence: dependency,
                    reference,
                    step,
                    prelude,
                    emission,
                    isolated_start: self.active.is_empty(),
                    owner,
                });
                if prelude.is_some() {
                    return Ok(Some(Entry {
                        event: None,
                        admission,
                    }));
                }
                ensure!(
                    self.active.len() < MAX_ACTIVE_DEPENDENCIES
                        && self.active.insert(dependency, Trace::default()).is_none(),
                    "Session outstanding dependency limit exceeded at Source sequence {dependency}"
                );
                (
                    if emission {
                        EventKind::Message
                    } else {
                        EventKind::Request
                    },
                    None,
                )
            }
            CaptureEvent::OutputStarted { output, .. } => {
                if self.cancelled_starts.remove(&event.sequence) {
                    self.pending_cancellations
                        .insert(event.sequence, dependency);
                    return Ok(None);
                }
                let Some(trace) = self.active.get_mut(&dependency) else {
                    return Ok(None);
                };
                let (started, delivered) = output_kinds(output);
                trace.outputs.push_back((event.sequence, delivered));
                (started, None)
            }
            CaptureEvent::OutputCancelled {
                started_sequence, ..
            } => {
                ensure!(
                    self.pending_cancellations.remove(&started_sequence) == Some(dependency),
                    "Source output cancellation at {} has no matching start",
                    event.sequence,
                );
                return Ok(None);
            }
            CaptureEvent::Output { output, .. } => {
                let Some(trace) = self.active.get_mut(&dependency) else {
                    return Ok(None);
                };
                let (_, delivered) = output_kinds(output);
                let receipt_start = if let Some((started, expected)) = trace.outputs.pop_front() {
                    ensure!(
                        expected == delivered,
                        "Source output at {} differs from its start",
                        event.sequence
                    );
                    Some(started)
                } else {
                    None
                };
                if terminal(delivered) {
                    ensure!(
                        trace.outputs.is_empty(),
                        "Source dependency terminated with outstanding outputs"
                    );
                    self.active.remove(&dependency);
                }
                (delivered, receipt_start)
            }
            CaptureEvent::Terminal { outcome, .. } => {
                let Some(trace) = self.active.remove(&dependency) else {
                    return Ok(None);
                };
                ensure!(
                    trace.outputs.is_empty(),
                    "Source dependency capture terminated with outstanding outputs"
                );
                let delivered = match outcome.as_str() {
                    "client_terminated" => EventKind::ClientTermination,
                    "server_terminated" => EventKind::ServerTermination,
                    "no_response" => EventKind::NoResponse,
                    _ => EventKind::ResponseEnd,
                };
                (delivered, None)
            }
            _ => return Ok(None),
        };
        let source = SourceEvent {
            sequence: event.sequence,
            offset_micros: event.offset_micros,
            dependency_sequence: dependency,
            kind,
        };
        Ok(Some(Entry {
            event: Some(StreamEvent {
                source,
                receipt_start,
            }),
            admission,
        }))
    }

    fn next(&mut self, runtime: &SequenceRuntime) -> Result<Option<Entry>> {
        loop {
            self.at = None;
            let Some(row) = self.timeline.next().transpose()? else {
                break;
            };
            let entry = match row {
                SessionTimelineEvent::Primary(event) => {
                    self.at = Some(event.sequence);
                    Some(Entry {
                        event: Some(StreamEvent {
                            source: driver_event(event),
                            receipt_start: None,
                        }),
                        admission: None,
                    })
                }
                SessionTimelineEvent::Dependency(event) => {
                    self.at = Some(event.sequence);
                    let timer_anchor = self.timer_anchor_on_dependency(&event);
                    let mut entry = self.dependency(event, runtime)?;
                    if let Some(anchor) = timer_anchor {
                        entry
                            .get_or_insert(Entry {
                                event: None,
                                admission: None,
                            })
                            .event
                            .get_or_insert(anchor);
                    }
                    entry
                }
                SessionTimelineEvent::Timer(RecordedEvent {
                    sequence,
                    offset_micros,
                    ..
                })
                | SessionTimelineEvent::ClockAnchor {
                    sequence,
                    offset_micros,
                } => {
                    self.at = Some(sequence);
                    Some(Entry {
                        event: Some(StreamEvent {
                            source: SourceEvent {
                                sequence,
                                offset_micros,
                                dependency_sequence: 0,
                                kind: EventKind::TimerAnchor,
                            },
                            receipt_start: None,
                        }),
                        admission: None,
                    })
                }
            };
            if let Some(entry) = entry {
                if !self.stopped
                    && let Some(event) = &entry.event
                {
                    self.validate_anchor(event.source)?;
                    if event.source.kind == EventKind::SessionStop {
                        self.stopped = true;
                        self.timer_anchors.clear();
                    }
                }
                return Ok(Some(entry));
            }
        }
        ensure!(
            self.active.is_empty(),
            "Source Session ended with unterminated dependencies"
        );
        ensure!(
            self.cancelled_starts.is_empty()
                && self.pending_cancellations.is_empty()
                && self.unscheduled_admissions.is_empty(),
            "Source Session disposition has no matching lifecycle row"
        );
        ensure!(
            self.decisions.next().transpose()?.is_none()
                && self.supplemental_preludes.is_empty()
                && self.reproved_transactions.is_empty(),
            "Source scope decision has no matching admission"
        );
        ensure!(
            self.timer_anchors.is_empty(),
            "Replay timer anchor is outside the Source Session"
        );
        ensure!(
            self.ownership.is_empty() && self.restored_mysql.is_empty(),
            "ownership corrections have no matching Source request: {:?}",
            self.ownership.keys().collect::<Vec<_>>()
        );
        ensure!(
            self.mandatory_seen == self.mandatory_count,
            "Source scheduled {} mandatory dependencies; the seal declares {}",
            self.mandatory_seen,
            self.mandatory_count
        );
        Ok(None)
    }

    fn read_batch(&mut self, runtime: &SequenceRuntime) -> Batch {
        let mut entries = Vec::with_capacity(BATCH_EVENTS);
        let mut bytes = 0;
        let mut tail = TransactionTail::default();
        let mut end = None;
        while (entries.len() < BATCH_EVENTS
            || entries.len() < BATCH_EVENTS + MAX_TAIL_EVENTS && tail.is_open())
            && bytes < BATCH_BYTES
        {
            match self.next(runtime) {
                Ok(Some(entry)) => {
                    bytes += entry
                        .admission
                        .as_ref()
                        .map_or(0, |admission| admission.reference.location.length);
                    tail.observe(entries.len(), &entry, runtime);
                    entries.push(entry);
                }
                Ok(None) => {
                    end = Some(Ok(()));
                    break;
                }
                Err(error) => {
                    let at = error
                        .downcast_ref::<session_timeline::PartialReplayStop>()
                        .map(|stop| stop.0)
                        .or(self.at);
                    end = Some(Err((at, error)));
                    break;
                }
            }
        }
        Batch {
            entries,
            end,
            possible_commits: tail.possible_commits,
        }
    }

    #[cfg(test)]
    pub(super) fn append_test_window(&mut self, runtime: &SequenceRuntime) -> Result<()> {
        let Batch { entries, end, .. } = self.read_batch(runtime);
        let complete = end
            .context("fixture exceeds one Source window")?
            .map_err(|(_, error)| error);
        complete?;
        runtime.push_stream(
            entries
                .into_iter()
                .filter_map(|entry| entry.event)
                .collect(),
            true,
        )
    }
}

fn output_kinds(output: OutputKind) -> (EventKind, EventKind) {
    use EventKind::*;
    match output {
        OutputKind::Headers => (ResponseHeadersStarted, ResponseHeaders),
        OutputKind::Part => (ResponsePartStarted, ResponsePart),
        OutputKind::End => (ResponseEndStarted, ResponseEnd),
        OutputKind::NoResponse => (NoResponseStarted, NoResponse),
        OutputKind::TargetStop => (TargetStopStarted, TargetStop),
        OutputKind::Terminated { termination } => match termination.side {
            traffic_model::TerminationSide::Client => (ClientTerminationStarted, ClientTermination),
            _ => (ServerTerminationStarted, ServerTermination),
        },
    }
}

fn terminal(kind: EventKind) -> bool {
    matches!(
        kind,
        EventKind::ResponseEnd
            | EventKind::ClientTermination
            | EventKind::ServerTermination
            | EventKind::NoResponse
            | EventKind::TargetStop
    )
}

pub(in crate::replay) async fn install<P: ReplayProtocolSet>(
    state: &mut RuntimeState<P>,
    summary: SessionSummary,
    mandatory_count: usize,
    reader: Arc<std::sync::Mutex<RecordReader>>,
    timeout: std::time::Duration,
    report: &Path,
) -> Result<Source> {
    let root = state.root_dir.clone();
    let report = report.to_owned();
    let anchors = state.timers.stream_session_anchors(TIMER_SCOPE)?;
    let cap = control::input_timing::source_fast_cap(state).map(std::time::Duration::from_millis);
    let recorded = state.timers.load_recorded(&root).await?;
    let gates = anchors.iter().filter_map(|(&sequence, anchors)| {
        anchors
            .iter()
            .any(|anchor| anchor.gates_event())
            .then_some(sequence)
    });
    let runtime = SequenceRuntime::streaming_session_with_timers(cap, gates, recorded);
    let providers = state.providers.clone();
    let (source, first, task_paths, inherited, generated, gaps) =
        tokio::task::spawn_blocking(move || {
            let mut ownership = ownership::load(&root, &report)?;
            let gaps = super::missing_http::Gaps::load(ownership.as_mut())?;
            let generated = super::generated::Inputs::load(&root, ownership.as_ref())?;
            let retained_requests = anchors
                .values()
                .flatten()
                .filter_map(|anchor| match *anchor {
                    timers::TimerAnchor::BeforeRequest(sequence) => Some(sequence),
                    _ => None,
                })
                .collect();
            let supplemental =
                schedule_continuation::collect(&root, &providers, retained_requests)?;
            let (mut source, first) =
                Source::open(&root, summary, mandatory_count, anchors, reader)?;
            let (task_paths, inherited) = if let Some(ownership) = ownership {
                source.restored_mysql = ownership.restored_mysql;
                source.ownership = ownership.dependencies;
                source.task_ownership = ownership.task_ownership;
                (ownership.task_paths, ownership.inherited_tasks)
            } else {
                (Vec::new(), Vec::new())
            };
            source.supplemental_preludes = supplemental;
            source.reproved_transactions = transaction_reproof::collect(&root, &providers)?;
            Ok::<_, anyhow::Error>((source, first, task_paths, inherited, generated, gaps))
        })
        .await
        .context("Session source opening task failed")??;
    runtime.push_stream(vec![first], false)?;
    state.native.configure_session_identities(mandatory_count)?;
    state.timers.activate(Some(TIMER_SCOPE));
    state.native.core.lifecycle.sequence.attach_run(
        traffic_replay::SequenceBinding::streaming_session(runtime.clone()),
    );
    let mut session = Session::new(runtime, timeout);
    session.generated = generated;
    gaps.check_targets(&state.targets)?;
    session.missing_http = gaps;
    session.task_paths = super::task_paths::TaskPaths::new(&task_paths);
    for task in task_paths {
        state.native.core.protect_task(task.scope, task.task_id);
    }
    for task in inherited {
        state
            .native
            .core
            .inherit_task(task.scope, task.task_id, task.owner)?;
    }
    session.prefetch = Some(super::prefetch::Responses::rolling());
    state.session_events = Some(session);
    state.sync_native_observation_scope();
    Ok(source)
}

pub(in crate::replay) async fn start<P: ReplayProtocolSet>(
    state: &Arc<Mutex<RuntimeState<P>>>,
    mut source: Source,
) {
    let mut locked = state.lock().await;
    let targets = locked
        .targets
        .iter()
        .cloned()
        .map(|target| {
            (
                TargetKey {
                    host: target.host.clone(),
                    port: target.port,
                },
                target,
            )
        })
        .collect();
    let preparation = Arc::new(preparation::Inputs {
        providers: locked.providers.clone(),
        native: locked.native.source_preparation(),
        root: locked.root_dir.clone(),
        task_ownership: std::mem::take(&mut source.task_ownership),
    });
    let session = locked.session_events.as_mut().expect("streaming Session");
    let runtime = session.runtime.clone();
    let state = Arc::downgrade(state);
    let prefetch = session.prefetch.clone().expect("rolling prefetch");
    session.stream_task = Some(
        tokio::spawn(produce(
            source,
            runtime,
            state,
            targets,
            prefetch,
            preparation,
        ))
        .abort_handle(),
    );
}

async fn produce<P: ReplayProtocolSet>(
    mut source: Source,
    runtime: Arc<SequenceRuntime>,
    state: std::sync::Weak<Mutex<RuntimeState<P>>>,
    mut targets: BTreeMap<TargetKey, ReplayTarget>,
    prefetch: Arc<super::prefetch::Responses>,
    inputs: Arc<preparation::Inputs>,
) {
    let mut timing = preparation::Timing::default();
    let mut changed = runtime.subscribe();
    while runtime.progress().matched == 0 && !runtime.failed() {
        if changed.changed().await.is_err() {
            return;
        }
    }
    drop(changed);
    while runtime.wait_for_stream_refill(LOW_WATER).await {
        let prepare = runtime.clone();
        let prepare_inputs = inputs.clone();
        let window_started = std::time::Instant::now();
        let result = tokio::task::spawn_blocking(move || {
            let mut batch = source.read_batch(&prepare);
            if let Err(error) = transaction_tail::refine(
                &prepare_inputs.providers,
                &mut batch.entries,
                &batch.possible_commits,
            ) {
                batch.end = Some(Err((source.at, error)));
                batch.entries.clear();
            }
            let prepared = preparation::Window::start(
                batch.entries,
                &prepare_inputs,
                &source.parallel_descriptors,
            );
            (source, prepared, batch.end)
        })
        .await;
        timing.window(window_started.elapsed());
        let (next, mut prepared, mut end) = match result {
            Ok(loaded) => loaded,
            Err(error) => {
                fail_after_prefix(&runtime, &state, None, error.into()).await;
                return;
            }
        };
        source = next;
        let mut first_chunk = true;
        loop {
            let waiting = std::time::Instant::now();
            let Some((mut entries, failure)) = prepared.next().await else {
                break;
            };
            timing.prepared(waiting.elapsed());
            let mut rejected = failure.is_some();
            if let Some(failure) = failure {
                end = Some(Err(failure));
            }
            let mut events = Vec::with_capacity(entries.len());
            let mut responses = Vec::new();
            let released = {
                let Some(state) = state.upgrade() else {
                    return;
                };
                let lock_started = std::time::Instant::now();
                let mut state = state.lock().await;
                timing.lock_wait(lock_started.elapsed());
                if runtime.failed() || state.finalized_at.is_some() {
                    return;
                }
                let hold_started = std::time::Instant::now();
                let result = if first_chunk {
                    state.native.core.discard_completed(&runtime)
                } else {
                    Ok(())
                };
                if result.is_ok() {
                    for Entry { event, admission } in &mut entries {
                        if let Some(admission) = admission {
                            let sequence = admission.admission.sequence;
                            match register(&mut state.native, &inputs.root, &mut targets, admission)
                            {
                                Ok(Some(index)) => {
                                    if let Some(response) =
                                        state.native.stored_response_preparation(index)
                                    {
                                        responses.push((index, response));
                                    }
                                }
                                Ok(None) => {}
                                Err(error) => {
                                    end = Some(Err((Some(sequence), error)));
                                    rejected = true;
                                    break;
                                }
                            }
                        }
                        events.extend(event.take());
                    }
                }
                state.native.core.seal();
                timing.lock_hold(hold_started.elapsed());
                result
            };
            if let Err(error) = released {
                fail_after_prefix(&runtime, &state, None, error).await;
                return;
            }
            drop(entries);
            prefetch.submit(responses);
            let last = prepared.is_empty();
            let finished = last && !rejected && matches!(&end, Some(Ok(())));
            if let Err(error) = runtime.push_stream(events, finished) {
                fail_after_prefix(&runtime, &state, source.at, error).await;
                return;
            }
            if rejected || last {
                break;
            }
            first_chunk = false;
        }
        match end {
            Some(Ok(())) => return,
            Some(Err((sequence, error))) => {
                fail_after_prefix(&runtime, &state, sequence, error).await;
                return;
            }
            None => {}
        }
    }
}

fn register(
    native: &mut native::Inventory,
    root: &Path,
    targets: &mut BTreeMap<TargetKey, ReplayTarget>,
    prepared: &mut PreparedAdmission,
) -> Result<Option<usize>> {
    let PreparedAdmission {
        admission,
        value,
        stored_request,
        exchange,
    } = prepared;
    let sequence = admission.sequence;
    let reference = &admission.reference;
    if let Some(proof) = admission.prelude {
        ensure!(
            admission.step.is_none(),
            "Source driver prelude has a business step"
        );
        native.exclude_driver_prelude(value, proof)?;
        return Ok(None);
    }
    if let Some(exchange) = exchange.take() {
        let registered = native.register_prepared_session(
            value,
            reference,
            targets,
            admission.step.clone(),
            *exchange,
        )?;
        ensure!(
            registered,
            "mandatory Source dependency at sequence {sequence} is unavailable"
        );
        return Ok(Some(usize::try_from(sequence)?));
    }
    let secrets = traffic_engine_replay::request_headers::SourceSecrets::new(root);
    if admission.emission
        && admission.step.is_none()
        && native.register_stored_emission(
            value,
            ReplaySource::Startup,
            targets,
            reference.clone(),
            &secrets,
        )?
    {
        return Ok(Some(usize::try_from(sequence)?));
    }
    if *stored_request
        && native.register_loaded_request(
            value,
            ReplaySource::Startup,
            targets,
            reference.clone(),
            &secrets,
            admission.step.clone(),
        )?
    {
        return Ok(Some(usize::try_from(sequence)?));
    }
    let loaded;
    let event = if admission.emission || *stored_request {
        loaded = reference.load_value()?;
        &loaded
    } else {
        value
    };
    native.register_scoped(
        event,
        ReplaySource::Startup,
        None,
        reference.location.line,
        targets,
        &secrets,
        admission.step.clone(),
    )?;
    ensure!(
        native
            .core
            .exchanges
            .get(usize::try_from(sequence)?)
            .is_some(),
        "mandatory Source dependency at sequence {sequence} is unavailable"
    );
    Ok(Some(usize::try_from(sequence)?))
}

async fn fail_after_prefix<P: ReplayProtocolSet>(
    runtime: &SequenceRuntime,
    state: &std::sync::Weak<Mutex<RuntimeState<P>>>,
    sequence: Option<u64>,
    error: anyhow::Error,
) {
    let mut changed = runtime.subscribe();
    while !runtime.failed() {
        if runtime.buffered() == 0 {
            if let Some(state) = state.upgrade()
                && let Some(session) = &mut state.lock().await.session_events
            {
                session.fail(
                    sequence,
                    None,
                    &format!("prepare Source Session event: {error:#}"),
                );
            }
            return;
        }
        if changed.changed().await.is_err() {
            return;
        }
    }
}
