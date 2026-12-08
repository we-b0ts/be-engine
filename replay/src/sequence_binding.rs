//! Native inventory positions bound to protocol-independent event schedules.
use crate::{PublishedMessageBatch, SequenceClaim, SequenceRuntime};
use anyhow::{Context, Result};
use std::{collections::HashMap, sync::Arc};

#[derive(Debug, Clone, Default)]
pub struct SequenceBinding {
    runtime: Option<Arc<SequenceRuntime>>,
    dependencies: HashMap<usize, u64>,
    positions: HashMap<u64, usize>,
    run: Option<Box<SequenceBinding>>,
    runtimes: Vec<Arc<SequenceRuntime>>,
    owners: HashMap<usize, Arc<SequenceRuntime>>,
}

impl SequenceBinding {
    pub fn streaming_session(runtime: Arc<SequenceRuntime>) -> Self {
        assert!(runtime.is_streaming());
        Self {
            runtime: Some(runtime.clone()),
            runtimes: vec![runtime],
            ..Self::default()
        }
    }

    pub fn new(
        runtime: Arc<SequenceRuntime>,
        references: impl Iterator<Item = (usize, u64)>,
    ) -> Self {
        let dependencies: HashMap<_, _> = references.collect();
        let positions = dependencies
            .iter()
            .map(|(index, dependency)| (*dependency, *index))
            .collect();
        Self {
            runtime: Some(runtime.clone()),
            dependencies,
            positions,
            run: None,
            runtimes: vec![runtime],
            owners: HashMap::new(),
        }
    }

    /// The outer Option distinguishes a prepared strict trace from low-level
    /// unscoped native fixtures. Only the current Source slot is visited.
    pub fn expected_index(&self) -> Option<Option<usize>> {
        let runtime = self.runtime.as_ref()?;
        Some(
            runtime
                .admissible_request()
                .and_then(|event| self.positions.get(&event.dependency_sequence).copied()),
        )
    }

    pub fn merge(bindings: Vec<Self>) -> Self {
        let mut combined = Self::default();
        for binding in bindings {
            for index in binding.dependencies.keys() {
                combined.owners.insert(
                    *index,
                    binding.runtime.as_ref().expect("scope runtime").clone(),
                );
            }
            combined.dependencies.extend(binding.dependencies);
            combined.positions.extend(binding.positions);
            combined.runtimes.extend(binding.runtimes);
        }
        combined
    }

    pub fn expected_in(&self, source: crate::ReplaySource) -> Option<Arc<[usize]>> {
        if source == crate::ReplaySource::Case {
            self.expected_index()
                .map(|index| index.into_iter().collect::<Vec<_>>().into())
        } else {
            let run = self.run.as_ref()?;
            Some(
                run.runtimes
                    .iter()
                    .filter_map(|runtime| {
                        let event = runtime.admissible_request()?;
                        run.position(runtime, event.dependency_sequence)
                    })
                    .collect::<Vec<_>>()
                    .into(),
            )
        }
    }

    pub fn expected_messages(&self, source: crate::ReplaySource) -> Option<Vec<usize>> {
        self.expected_message_indices(source).map(Iterator::collect)
    }

    pub(crate) fn expected_message_indices(
        &self,
        source: crate::ReplaySource,
    ) -> Option<impl Iterator<Item = usize> + '_> {
        let (binding, runtimes) = if source == crate::ReplaySource::Case {
            (self, std::slice::from_ref(self.runtime.as_ref()?))
        } else {
            let run = self.run.as_deref()?;
            (run, run.runtimes.as_slice())
        };
        Some(runtimes.iter().filter_map(move |runtime| {
            let event = runtime.admissible_message()?;
            binding.position(runtime, event.dependency_sequence)
        }))
    }

    pub(crate) fn session_position(&self, dependency: u64) -> Option<usize> {
        let (run, runtime) = self.session_run()?;
        run.position(runtime, dependency)
    }

    pub(crate) fn request_window_end(
        &self,
        index: usize,
        span: std::time::Duration,
    ) -> Option<crate::stream::RequestWindow> {
        let (_, runtime) = self.session_run()?;
        runtime.request_window_end(index.try_into().ok()?, span)
    }

    pub(crate) fn overlapping_request_window(
        &self,
        index: usize,
    ) -> Option<crate::stream::RequestWindow> {
        let (_, runtime) = self.session_run()?;
        runtime.overlapping_request_window(index.try_into().ok()?)
    }

    pub(crate) fn concurrent_request_tail(&self) -> impl Iterator<Item = (usize, bool)> + '_ {
        self.session_run()
            .into_iter()
            .filter(|(_, runtime)| runtime.is_streaming())
            .flat_map(|(run, runtime)| {
                runtime.concurrent_request_tail().into_iter().filter_map(
                    move |(dependency, crossed_output)| {
                        run.position(runtime, dependency)
                            .map(|index| (index, crossed_output))
                    },
                )
            })
    }

    pub(crate) fn concurrent_read_window(
        &self,
        head: crate::SourceEvent,
    ) -> Option<crate::stream::RequestWindow> {
        self.session_run()?.1.concurrent_read_window(head)
    }

    pub(crate) fn stalled_read_window(
        &self,
        head: crate::SourceEvent,
    ) -> Option<crate::runtime::StalledReadWindow> {
        self.session_run()?.1.stalled_read_window(head)
    }

    pub(crate) fn plan_stalled_read_reply(
        &self,
        dependency: u64,
        window: &crate::runtime::StalledReadWindow,
    ) -> Option<crate::early_reply::EarlyReply> {
        self.session_run()?
            .1
            .plan_stalled_read_reply(dependency, window)
    }

    pub(crate) fn is_streaming_session(&self) -> bool {
        self.session_run()
            .is_some_and(|(_, runtime)| runtime.is_streaming())
    }

    pub(crate) fn plan_early_reply(
        &self,
        dependency: u64,
        order: crate::early_reply::ReplyOrder,
    ) -> Option<crate::early_reply::EarlyReply> {
        self.session_run()?.1.plan_early_reply(dependency, order)
    }

    pub(crate) fn request_early_read_window(&self, head: crate::SourceEvent) {
        if let Some((_, runtime)) = self.session_run() {
            runtime.request_early_read_window(head);
        }
    }

    pub(crate) fn claim_early_reply(
        &self,
        reply: crate::early_reply::EarlyReply,
    ) -> Result<Option<SequenceClaim>> {
        let (run, _) = self
            .session_run()
            .context("early reply has no live Session")?;
        run.runtimes[0].claim_early_reply(reply)
    }

    fn position(&self, runtime: &SequenceRuntime, dependency: u64) -> Option<usize> {
        if runtime.is_streaming() {
            usize::try_from(dependency).ok()
        } else {
            self.positions.get(&dependency).copied()
        }
    }

    pub(crate) fn matches_message_batch(&self, batch: &PublishedMessageBatch) -> bool {
        self.session_run()
            .is_some_and(|(_, runtime)| batch.belongs_to(runtime))
    }

    fn session_run(&self) -> Option<(&Self, &SequenceRuntime)> {
        let run = self.run.as_deref()?;
        let [runtime] = run.runtimes.as_slice() else {
            return None;
        };
        runtime
            .is_session_trace()
            .then_some((run, runtime.as_ref()))
    }

    pub fn subscriptions(&self) -> Vec<tokio::sync::watch::Receiver<u64>> {
        self.runtimes
            .iter()
            .map(|runtime| runtime.subscribe())
            .chain(
                self.run
                    .iter()
                    .flat_map(|run| run.runtimes.iter().map(|runtime| runtime.subscribe())),
            )
            .collect()
    }

    pub fn attach_run(&mut self, run: SequenceBinding) {
        self.run = Some(Box::new(run));
    }

    pub(crate) fn is_session_trace(&self) -> bool {
        self.run.as_ref().is_some_and(|run| {
            run.runtimes
                .iter()
                .any(|runtime| runtime.is_session_trace())
        })
    }

    pub(crate) fn allows_stalled_replies(&self) -> bool {
        self.session_run()
            .is_some_and(|(_, runtime)| runtime.allows_stalled_replies())
    }

    pub fn claim(&self, index: usize) -> Result<Option<SequenceClaim>> {
        if let Some(runtime) = self
            .runtime
            .as_ref()
            .filter(|runtime| runtime.is_streaming())
        {
            return runtime.admit(u64::try_from(index)?).map(Some);
        }
        let Some(dependency) = self.dependencies.get(&index) else {
            return self.run.as_ref().map_or(Ok(None), |run| run.claim(index));
        };
        self.owners
            .get(&index)
            .or(self.runtime.as_ref())
            .context("sequence binding has no runtime")?
            .admit(*dependency)
            .map(Some)
    }
}
