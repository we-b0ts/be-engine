use super::*;
use crate::{EventKind, SequencePlan, SequenceRuntime, SourceEvent};
use tokio::sync::oneshot;
use tokio::time::Duration;

#[derive(Default)]
struct State {
    lifecycle: Lifecycle,
    epoch: u64,
    ready: bool,
    finalized: bool,
    sequence: Option<Arc<SequenceRuntime>>,
    observations: usize,
    commits: usize,
    rejections: usize,
    missing: usize,
}

impl ExecutionState for State {
    type Observation = u64;

    fn is_finalized(&self) -> bool {
        self.finalized
    }

    fn cancel_reason(&self, observation: &u64) -> Option<&'static str> {
        (self.epoch != *observation).then_some("request scope changed")
    }

    fn sequence_wait(&self, bytes: usize) -> Option<RequestWait> {
        RequestWait::new(
            self.sequence
                .iter()
                .cloned()
                .map(|sequence| (false, sequence)),
            bytes,
        )
    }

    fn record_missing(&mut self, _observation: &u64, _waiter: &RequestWait) {
        self.missing += 1;
    }
}

struct Request {
    observed: Option<oneshot::Sender<()>>,
}

impl RequestAdapter<State> for Request {
    type Matched = u64;
    type Error = &'static str;

    fn sequence_request_bytes(&self) -> Option<usize> {
        Some(1)
    }

    fn observe_once(&mut self, state: &mut State) -> u64 {
        state.observations += 1;
        if let Some(observed) = self.observed.take() {
            let _ = observed.send(());
        }
        state.epoch
    }

    fn try_select(&mut self, state: &mut State, observation: &u64) -> Result<u64, &'static str> {
        state.ready.then_some(*observation).ok_or("waiting")
    }

    fn wait_dependency<'a>(
        &self,
        state: &'a State,
        _observation: &u64,
        _error: &&'static str,
    ) -> Option<WaitDependency<'a>> {
        (!state.ready).then(|| WaitDependency::changed(&state.lifecycle))
    }

    fn interrupted(&self, reason: &'static str) -> &'static str {
        reason
    }

    fn on_selected(
        &mut self,
        state: &mut State,
        _observation: &u64,
        _matched: &mut u64,
    ) -> Result<(), &'static str> {
        state.commits += 1;
        Ok(())
    }

    fn on_rejected(&mut self, state: &mut State, _observation: &u64, _error: &&'static str) {
        state.rejections += 1;
    }
}

#[tokio::test]
async fn a_new_context_reuses_observation_wait_and_commit_without_native_types() {
    let state = Arc::new(Mutex::new(State::default()));
    let (observed, observing) = oneshot::channel();
    let shared = state.clone();
    let execution = tokio::spawn(async move {
        execute(
            &shared,
            &mut Request {
                observed: Some(observed),
            },
            Instant::now() + std::time::Duration::from_secs(2),
        )
        .await
    });
    observing.await.unwrap();
    {
        let mut state = state.lock().await;
        state.ready = true;
        state.lifecycle.notify_waiters();
    }
    assert_eq!(execution.await.unwrap(), Ok(0));
    let state = state.lock().await;
    assert_eq!(state.observations, 1);
    assert_eq!(state.commits, 1);
    assert_eq!(state.rejections, 0);
}

#[tokio::test]
async fn cancellation_and_finalization_retain_the_framework_boundary() {
    let state = Arc::new(Mutex::new(State::default()));
    let (observed, observing) = oneshot::channel();
    let shared = state.clone();
    let execution = tokio::spawn(async move {
        execute(
            &shared,
            &mut Request {
                observed: Some(observed),
            },
            Instant::now() + std::time::Duration::from_secs(2),
        )
        .await
    });
    observing.await.unwrap();
    {
        let mut state = state.lock().await;
        state.epoch += 1;
        state.ready = true;
        state.lifecycle.notify_waiters();
    }
    assert_eq!(execution.await.unwrap(), Err("request scope changed"));
    {
        let mut state = state.lock().await;
        assert_eq!(state.observations, 1);
        assert_eq!(state.commits, 0);
        assert_eq!(state.rejections, 1);
        state.finalized = true;
    }
    let result = execute(
        &state,
        &mut Request { observed: None },
        Instant::now() + std::time::Duration::from_secs(2),
    )
    .await;
    assert_eq!(result, Err("Replay session is finalized"));
    assert_eq!(state.lock().await.observations, 1);
}

#[tokio::test(start_paused = true)]
async fn earlier_request_grace_does_not_time_out_pending_response_delivery() {
    let plan = SequencePlan::compile(
        [
            (1, 1, EventKind::Request),
            (2, 1, EventKind::ResponseEnd),
            (3, 3, EventKind::Request),
            (4, 3, EventKind::ResponseEnd),
        ]
        .map(|(sequence, dependency_sequence, kind)| SourceEvent {
            sequence,
            dependency_sequence,
            offset_micros: sequence,
            kind,
        }),
    )
    .unwrap();
    let sequence = SequenceRuntime::new(plan);
    let state = Arc::new(Mutex::new(State {
        sequence: Some(sequence.clone()),
        ..State::default()
    }));
    let mut request = Request { observed: None };
    let deadline = Instant::now() + Duration::from_secs(30);
    let execution = execute(&state, &mut request, deadline);
    tokio::pin!(execution);
    assert!(futures_util::poll!(&mut execution).is_pending());

    let response = sequence.admit(1).unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures_util::poll!(&mut execution).is_pending());

    state.lock().await.ready = true;
    response.wait_delivery(deadline).await.unwrap();
    response.publish().unwrap();
    assert_eq!(execution.await, Ok(0));
    let state = state.lock().await;
    assert_eq!(state.observations, 1);
    assert_eq!(state.commits, 1);
    assert_eq!(state.missing, 0);
}
