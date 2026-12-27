//! One frozen timeline for dependency providers and the primary input driver.
pub(super) mod generated;
mod locations;
pub(super) mod missing_http;
pub(super) mod pending_requests;
pub(super) use pending_requests::evidence::Observed as RejectedArrival;
pub(super) mod prefetch;
pub(super) mod streaming;
pub(super) mod task_paths;
#[cfg(test)]
mod tests;

use super::*;
use std::time::Duration;
use tokio::time::Instant;
use traffic_engine_verification::primary_protocol::assertion::ResponseBlocker;
use traffic_recording_store::{
    session::PrimaryEventKind,
    session_timeline::{self, SessionTimelineEvent},
};
use traffic_replay::{
    EventKind, SequencePlan, SequenceProgress, SequenceRuntime, SessionPlanEvent, SourceEvent,
};
use traffic_session_findings::{Finding, Journal, Summary};

pub(super) const TIMER_SCOPE: &str = "session";

#[derive(Debug)]
pub(super) struct Session {
    pub(super) runtime: Arc<SequenceRuntime>,
    pub(super) no_progress_timeout: Duration,
    pub(super) prefetch: Option<Arc<prefetch::Responses>>,
    pub(super) stream_task: Option<tokio::task::AbortHandle>,
    first_failure: Option<Failure>,
    pub(super) timer_wakes: timers::RecentWakes,
    pub(super) timer_decisions: Option<timers::InferenceJournal>,
    pub(super) pending_requests: pending_requests::PendingRequests,
    pub(super) generated: generated::Inputs,
    pub(super) missing_http: missing_http::Gaps,
    pub(super) task_paths: task_paths::TaskPaths,
    first_deferred_response: Option<u64>,
    http_header_findings: Option<Journal>,
    pub(super) policy_inferences: traffic_contract::compare::InferenceTrace,
}

#[derive(Debug, Clone, Serialize)]
enum FailureContext {
    #[serde(rename = "request_context")]
    Request(pending_requests::evidence::RequestContext),
    #[serde(rename = "response_context")]
    Response(ResponseBlocker),
    #[serde(rename = "generated_context")]
    Generated(Box<traffic_model::observation::generated::diagnosis::Failure>),
}

#[derive(Debug, Clone, Serialize)]
struct Failure {
    expected: Option<SourceEvent>,
    #[serde(flatten)]
    context: Option<FailureContext>,
    reported_sequence: Option<u64>,
    target_observation_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observation_role: Option<&'static str>,
    reason: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    optimistic_timer_wakes: Vec<timers::OptimisticWake>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    planned_timer_wakes: Vec<timers::PlannedWake>,
    #[serde(skip_serializing_if = "Option::is_none")]
    later_source_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<FailureOrigin>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum FailureOrigin {
    Engine,
}

#[derive(Debug, Serialize)]
pub(super) struct Report {
    #[serde(flatten)]
    progress: SequenceProgress,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    derived_http_exchanges: Vec<missing_http::Receipt>,
    failure: Option<Failure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_deferred_response: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deferred_http_header_findings: Option<Summary>,
}

impl Report {
    pub(super) fn complete(&self) -> bool {
        self.progress.complete && self.failure.is_none()
    }

    pub(super) fn failed(&self) -> bool {
        self.progress.failed || self.failure.is_some()
    }
}

impl Session {
    pub(super) fn new(runtime: Arc<SequenceRuntime>, no_progress_timeout: Duration) -> Self {
        Self {
            runtime,
            no_progress_timeout,
            prefetch: None,
            stream_task: None,
            first_failure: None,
            timer_wakes: Default::default(),
            timer_decisions: None,
            pending_requests: Default::default(),
            generated: Default::default(),
            missing_http: Default::default(),
            task_paths: Default::default(),
            first_deferred_response: None,
            http_header_findings: None,
            policy_inferences: Default::default(),
        }
    }

    pub(super) async fn prepare_evidence(&mut self, report: &Path) -> Result<()> {
        let stem = report
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("replay-report");
        let evidence = report.with_file_name(format!("{stem}-deferred-http-header-findings.jsonl"));
        match tokio::fs::remove_file(&evidence).await {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error).context("clear stale HTTP header repair evidence"),
        }
        self.http_header_findings = Some(Journal::new(evidence));
        self.timer_decisions = Some(timers::InferenceJournal::prepare(report).await?);
        Ok(())
    }

    pub(super) fn record_http_header_findings(
        &mut self,
        sequence: u64,
        headers: &[String],
        target_observation_id: Option<Uuid>,
    ) -> Result<()> {
        self.http_header_findings
            .as_mut()
            .context("HTTP header repair evidence is not initialized")?
            .record(
                sequence,
                headers.iter().map(|header| Finding::DependencyHeader {
                    header: header.clone(),
                    target_observation_id,
                }),
            )?;
        Ok(())
    }

    fn http_header_summary(&self) -> Option<&Summary> {
        self.http_header_findings.as_ref()?.summary()
    }

    pub(super) fn has_deferred_findings(&self) -> bool {
        self.first_deferred_response.is_some() || self.http_header_summary().is_some()
    }

    pub(super) fn report(&self) -> Report {
        let mut report = self.progress_report();
        report.derived_http_exchanges = self.missing_http.receipts();
        report
    }

    // The driver consumes the current position and failure. Derived exchange
    // receipts can outgrow a control frame and belong to the full report.
    fn progress_report(&self) -> Report {
        let progress = self.runtime.progress();
        let mut failure = self.first_failure.clone().or_else(|| {
            progress.failed.then(|| Failure {
                expected: progress.expected,
                context: None,
                reported_sequence: None,
                target_observation_id: None,
                observation_role: None,
                reason: "recorded dependency delivery or termination failed".into(),
                later_source_seq: None,
                origin: None,
                optimistic_timer_wakes: Vec::new(),
                planned_timer_wakes: Vec::new(),
            })
        });
        if let Some(failure) = &mut failure
            && let Some(expected) = failure.expected
        {
            failure.optimistic_timer_wakes =
                self.timer_wakes.near(expected, failure.reported_sequence);
            if failure
                .reported_sequence
                .is_none_or(|reported| expected.sequence <= reported)
            {
                failure.planned_timer_wakes = self.timer_wakes.planned_at(expected.sequence);
            }
        }
        Report {
            derived_http_exchanges: Vec::new(),
            progress,
            failure,
            first_deferred_response: self.first_deferred_response,
            deferred_http_header_findings: self.http_header_summary().cloned(),
        }
    }

    pub(super) fn fail(&mut self, sequence: Option<u64>, observation: Option<Uuid>, reason: &str) {
        self.record_failure(sequence, observation, reason, None, None, None);
    }

    fn fail_with_context(&mut self, sequence: Option<u64>, error: &anyhow::Error) {
        let context = error
            .downcast_ref::<generated::Rejected>()
            .map(|err| FailureContext::Generated(err.context.clone()));
        self.record_failure(sequence, None, &error.to_string(), None, None, context);
    }

    pub(super) fn fail_request(
        &mut self,
        native: &native::Inventory,
        rejected: Option<RejectedArrival<'_>>,
        sequence: Option<u64>,
        observation: Option<Uuid>,
        reason: &str,
        later_source_seq: Option<u64>,
    ) {
        if self.first_failure.is_some() {
            return;
        }
        let context = self
            .runtime
            .expected()
            .filter(|e| e.kind == EventKind::Request)
            .map(|e| {
                self.pending_requests
                    .evidence(native, e, observation, rejected)
            });
        self.record_failure(
            sequence,
            observation,
            reason,
            None,
            later_source_seq,
            context.map(FailureContext::Request),
        );
    }

    fn fail_response(
        &mut self,
        sequence: u64,
        reason: &str,
        response: ResponseBlocker,
    ) -> Result<()> {
        if self.first_failure.is_some() {
            return Ok(());
        }
        response.validate()?;
        ensure!(
            self.runtime.expected().is_some_and(|expected| {
                expected.sequence == sequence
                    && matches!(
                        expected.kind,
                        EventKind::PrimaryResponseEnd | EventKind::PrimaryResponseHeaders
                    )
            }),
            "response evidence requires the expected primary HTTP response"
        );
        self.record_failure(
            Some(sequence),
            None,
            reason,
            None,
            None,
            Some(FailureContext::Response(response)),
        );
        Ok(())
    }

    pub(super) fn fail_engine(&mut self, sequence: Option<u64>, reason: &str) {
        self.record_failure(
            sequence,
            None,
            reason,
            Some(FailureOrigin::Engine),
            None,
            None,
        );
    }

    fn record_failure(
        &mut self,
        sequence: Option<u64>,
        observation: Option<Uuid>,
        reason: &str,
        origin: Option<FailureOrigin>,
        later_source_seq: Option<u64>,
        mut context: Option<FailureContext>,
    ) {
        if self.first_failure.is_some() {
            return;
        }
        if let Some(FailureContext::Request(context)) = &mut context {
            context.attach_inputs(&self.generated);
        }
        self.first_failure = Some(Failure {
            expected: self.runtime.expected(),
            context,
            reported_sequence: sequence,
            target_observation_id: observation,
            observation_role: (observation.is_some()
                && reason == traffic_replay::request::MISSING_REQUEST_TIMEOUT)
                .then_some("pending_request"),
            reason: reason.chars().take(2048).collect(),
            optimistic_timer_wakes: Vec::new(),
            planned_timer_wakes: Vec::new(),
            later_source_seq,
            origin,
        });
        self.stop_prefetch();
        self.runtime.abort();
    }

    pub(super) fn stop_prefetch(&mut self) {
        if let Some(task) = self.stream_task.take() {
            task.abort();
        }
        if let Some(prefetch) = self.prefetch.take() {
            prefetch.close();
        }
    }

    fn response(&self, error: Option<&str>) -> Value {
        let report = self.progress_report();
        let error = error.or_else(|| {
            report
                .failure
                .as_ref()
                .map(|failure| failure.reason.as_str())
        });
        serde_json::json!({"ok": error.is_none(), "error": error, "session_events": report})
    }
}

fn driver_event(event: traffic_model::trace::RecordedEvent<PrimaryEventKind>) -> SourceEvent {
    SourceEvent {
        sequence: event.sequence,
        dependency_sequence: 0,
        offset_micros: event.offset_micros,
        kind: match event.event {
            PrimaryEventKind::SourceStart => EventKind::SessionSourceStart,
            PrimaryEventKind::Scheduler => EventKind::SessionScheduler,
            PrimaryEventKind::Ready => EventKind::SessionReady,
            PrimaryEventKind::Stop => EventKind::SessionStop,
            PrimaryEventKind::SourceExit => EventKind::SessionSourceExit,
            PrimaryEventKind::PrimaryRequest => EventKind::PrimaryRequest,
            PrimaryEventKind::PrimaryResponseHeaders => EventKind::PrimaryResponseHeaders,
            PrimaryEventKind::PrimaryResponsePart => EventKind::PrimaryResponsePart,
            PrimaryEventKind::PrimaryResponseTrailers => EventKind::PrimaryResponseTrailers,
            PrimaryEventKind::PrimaryResponseEnd => EventKind::PrimaryResponseEnd,
            PrimaryEventKind::PrimaryCancel => EventKind::PrimaryCancel,
        },
    }
}

pub(super) fn source_scope(source: &Path) -> Result<attribution::Frozen> {
    let (root, manifest) = crate::dependency_index::recording::manifest(source)?;
    ensure!(
        root == source,
        "session Replay requires the sealed recording root"
    );
    ensure!(
        manifest.readable_session(),
        "session recording has incomplete capture coverage"
    );
    ensure!(
        manifest
            .files
            .iter()
            .any(|file| { file.path == traffic_recording_store::session::FILE && file.length > 0 }),
        "sealed recording has no session event journal"
    );
    let partial = !manifest.capture_complete && manifest.coverage.replay_stop_before.is_some();
    let inventory = manifest.semantic_inventory;
    ensure!(
        partial || inventory.unsupported_by_scope.is_empty(),
        "session recording has unsupported mandatory dependencies: {:?}",
        inventory.unsupported_by_scope
    );
    ensure!(
        inventory
            .by_owner_kind
            .get("startup")
            .copied()
            .unwrap_or_default()
            == inventory.total_mandatory,
        "session recording has dependencies outside its finite session scope"
    );
    Ok(attribution::Frozen {
        run_value_scopes: BTreeMap::new(),
        snapshot: None,
        startup: Some(crate::dependency_index::recording::dependency_path(&root)),
        process: None,
        unattributed: None,
        batch_scope: None,
    })
}

pub(super) fn plan(
    root: &Path,
    references: BTreeSet<u64>,
    driver_preludes: BTreeSet<u64>,
) -> Result<Arc<SequencePlan>> {
    let (_, manifest) = crate::dependency_index::recording::manifest(root)?;
    ensure!(
        references.is_disjoint(&driver_preludes),
        "driver-prelude exclusion overlaps a scheduled mandatory dependency"
    );
    ensure!(
        usize::try_from(manifest.semantic_inventory.total_mandatory)?
            == references.len() + driver_preludes.len(),
        "session dependencies loaded {} mandatory references and {} proven driver-prelude references, but Source sealed {}",
        references.len(),
        driver_preludes.len(),
        manifest.semantic_inventory.total_mandatory,
    );
    let mut unseen_preludes = driver_preludes;
    let mut admissions = 0;
    let events = session_timeline::read_for_replay(root)?.filter_map(|row| match row {
        Err(error) => Some(Err(error)),
        Ok(SessionTimelineEvent::Primary(event)) => {
            Some(Ok(SessionPlanEvent::Driver(driver_event(event))))
        }
        Ok(SessionTimelineEvent::Dependency(event)) => {
            let sequence = event.event.dependency_sequence()?;
            if sequence == event.sequence {
                unseen_preludes.remove(&sequence);
                admissions += usize::from(references.contains(&sequence));
            }
            references
                .contains(&sequence)
                .then_some(Ok(SessionPlanEvent::Dependency(event)))
        }
        Ok(SessionTimelineEvent::ClockAnchor { .. }) => None,
        Ok(SessionTimelineEvent::Timer(event)) => Some(Err(anyhow::anyhow!(
            "Source timer at sequence {} requires streaming Session Replay",
            event.sequence
        ))),
    });
    let plan = SequencePlan::compile_session(events)?;
    ensure!(
        admissions == references.len() && unseen_preludes.is_empty(),
        "session dependency inventory is missing a Source event trace"
    );
    Ok(plan)
}

pub(super) async fn control<P: ReplayProtocolSet>(
    request: &ReplayControlRequest,
    state: Arc<Mutex<RuntimeState<P>>>,
) -> Value {
    match control_result(request, &state).await {
        Ok(()) => {
            let locked = state.lock().await;
            let session = locked.session_events.as_ref().expect("session mode");
            // The persistent driver stream consumes only an acknowledgement.
            // Still surface an intervening failure before returning success.
            if matches!(request.command.as_str(), "session_wait" | "session_commit")
                && matches!(
                    request.parameters.get("keep_alive"),
                    Some(traffic_value::Value::Bool(true))
                )
                && session.first_failure.is_none()
                && !session.runtime.failed()
            {
                return serde_json::json!({"ok":true});
            }
            session.response(None)
        }
        Err(error) => {
            let error = error.to_string();
            let state = state.lock().await;
            state.session_events.as_ref().map_or_else(
                || serde_json::json!({"ok": false, "error": error}),
                |session| session.response(Some(&error)),
            )
        }
    }
}

async fn control_result<P: ReplayProtocolSet>(
    request: &ReplayControlRequest,
    state: &Arc<Mutex<RuntimeState<P>>>,
) -> Result<()> {
    let mut locked = state.lock().await;
    ensure!(locked.finalized_at.is_none(), "Replay is already finalized");
    ensure!(
        locked.session_events.is_some(),
        "session event Replay is not enabled"
    );
    if request.command == "session_status" {
        return Ok(());
    }
    let sequence = match request.parameters.get("sequence") {
        Some(traffic_value::Value::Number(traffic_value::Number::Unsigned(sequence))) => *sequence,
        _ => anyhow::bail!("session event control requires a sequence"),
    };
    if request.command == "session_commit" && !locked.target_session_stopped {
        locked = match super::timers::settle_cancellation(locked, state, sequence).await {
            Ok(locked) => locked,
            Err(error) => {
                if let Some(session) = state.lock().await.session_events.as_mut() {
                    session.fail(Some(sequence), None, &error.to_string());
                }
                return Ok(());
            }
        };
    }
    // A Target can exit as the final SDK reply is being written. Let the
    // sender publish the receipt without holding the session mutex.
    if request.command == "session_commit"
        && let Some(session) = locked.session_events.as_ref()
        && let Some(receipts) = session.generated.outstanding()
        && session.first_failure.is_none()
        && session.runtime.expected().is_some_and(|event| {
            event.sequence == sequence && event.kind == EventKind::SessionSourceExit
        })
    {
        let timeout = session.no_progress_timeout;
        drop(locked);
        let timed_out = tokio::time::timeout(timeout, receipts.settle())
            .await
            .is_err();
        locked = state.lock().await;
        if timed_out {
            if let Some(session) = locked.session_events.as_mut() {
                session.fail(
                    Some(sequence),
                    None,
                    "generated input delivery timed out before Source exit",
                );
            }
            return Ok(());
        }
    }
    let RuntimeState {
        native,
        timers,
        target_session_stopped,
        session_events,
        ..
    } = &mut *locked;
    let session = session_events
        .as_mut()
        .context("session event Replay is not enabled")?;
    if request.command == "session_fail" {
        let reason = request
            .parameters
            .get("reason")
            .and_then(traffic_value::Value::as_str)
            .filter(|reason| !reason.is_empty())
            .context("session failure requires a reason")?;
        if let Some(context) = request.parameters.get("response_context") {
            let blocker = serde_json::from_value(serde_json::to_value(context)?)?;
            return session.fail_response(sequence, reason, blocker);
        }
        session.fail_request(native, None, Some(sequence), None, reason, None);
        return Ok(());
    }
    let before_dependency = match request.parameters.get("before_dependency_request") {
        None => false,
        Some(traffic_value::Value::Bool(true)) if request.command == "session_wait" => true,
        _ => anyhow::bail!("before_dependency_request requires a session wait"),
    };
    if !before_dependency && !session.runtime.is_streaming() {
        ensure!(
            session.runtime.driver_event(sequence).is_some(),
            "Source sequence {sequence} is not a driver event"
        );
    }
    if request.command == "session_commit" {
        let deferred = match request.parameters.get("deferred_response") {
            None => false,
            Some(traffic_value::Value::Bool(deferred)) => *deferred,
            _ => anyhow::bail!("deferred_response must be a boolean"),
        };
        let inferences = request
            .parameters
            .get("policy_inferences")
            .map(
                |trace| -> Result<traffic_contract::compare::InferenceTrace> {
                    let trace: traffic_contract::compare::InferenceTrace =
                        serde_json::from_value(serde_json::to_value(trace)?)?;
                    ensure!(
                        trace.is_bounded(),
                        "response policy inference exceeds its bound"
                    );
                    Ok(trace)
                },
            )
            .transpose()?;
        let pairs = request.identity_pairs.as_deref();
        let mut stopping = false;
        let committed = if pairs.is_some() || inferences.is_some() || deferred {
            // The driver already asserted the complete response and its formats.
            let pairs = pairs.unwrap_or_default();
            crate::value_contract::response_constraints::validate_pair_count(pairs)?;
            session.runtime.commit_driver_with(sequence, |event| {
                ensure!(
                    event.kind == EventKind::PrimaryResponseEnd
                        || (event.kind == EventKind::PrimaryResponseHeaders
                            && deferred
                            && pairs.is_empty()
                            && inferences.is_none()),
                    "response value observations require a response end or deferred headers"
                );
                if !pairs.is_empty() {
                    native.commit_session_response_identities(pairs)?;
                }
                Ok(())
            })
        } else {
            session.runtime.commit_driver_with(sequence, |event| {
                if event.kind == EventKind::SessionSourceExit {
                    session.generated.verify()?;
                    session.missing_http.verify()?;
                }
                stopping = event.kind == EventKind::SessionStop;
                if stopping {
                    session.generated.stop(event.offset_micros);
                }
                Ok(())
            })
        };
        match committed {
            Ok(()) => {
                if stopping {
                    *target_session_stopped = true;
                    timers.session_stopped();
                    native.core.lifecycle.notify_waiters();
                }
                if deferred {
                    session.first_deferred_response.get_or_insert(sequence);
                }
                if let Some(mut trace) = inferences {
                    trace.scope(None, Some("primary_response"), Some(sequence));
                    session.policy_inferences.merge(trace);
                }
            }
            Err(error) => session.fail_with_context(Some(sequence), &error),
        }
        return Ok(());
    }
    let runtime = session.runtime.clone();
    let timeout = session.no_progress_timeout;
    drop(locked);
    let mut changed = runtime.subscribe();
    let mut previous = None;
    let mut deadline = Instant::now() + timeout;
    loop {
        let progress = runtime.progress();
        if progress.failed {
            return Ok(());
        }
        if progress
            .expected
            .is_some_and(|event| event.sequence == sequence)
            && (before_dependency || !runtime.event_is_gated(sequence))
        {
            if before_dependency {
                ensure!(
                    progress
                        .expected
                        .is_some_and(|event| event.kind == EventKind::Request),
                    "Source sequence {sequence} is not a dependency request boundary"
                );
                return Ok(());
            }
            ensure!(
                progress
                    .expected
                    .is_some_and(|event| event.kind.is_session_driver_event()),
                "Source sequence {sequence} is not a driver event"
            );
            if let Some(due) = runtime
                .driver_due(sequence)
                .filter(|due| *due > Instant::now())
            {
                tokio::select! {
                    _ = tokio::time::sleep_until(due) => {},
                    result = changed.changed() => { result.context("session Replay sequence closed")?; },
                }
                continue;
            }
            if let Some(case) = request.parameters.get("response_case_id") {
                let id = case.as_str().context("response_case_id must be a UUID")?;
                runtime.set_primary_response_case(sequence, Uuid::parse_str(id)?)?;
            }
            return Ok(());
        }
        if progress.complete
            || progress
                .expected
                .is_some_and(|event| event.sequence > sequence)
        {
            anyhow::bail!("Source driver sequence {sequence} has already been passed");
        }
        if progress.last_sequence != previous {
            previous = progress.last_sequence;
            deadline = Instant::now() + timeout;
        }
        if tokio::time::timeout_at(deadline, changed.changed())
            .await
            .is_err()
        {
            let mut state = state.lock().await;
            if runtime.progress().last_sequence == previous {
                let RuntimeState {
                    session_events,
                    native,
                    ..
                } = &mut *state;
                session_events.as_mut().expect("session mode").fail_request(
                    native,
                    None,
                    Some(sequence),
                    None,
                    "next recorded event did not occur before the Replay progress deadline",
                    None,
                );
                return Ok(());
            }
        }
    }
}
