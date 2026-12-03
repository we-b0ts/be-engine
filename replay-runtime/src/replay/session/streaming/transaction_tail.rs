//! Revalidate a bounded writable tail in schedules sealed by older engines.
use super::*;
use traffic_engine_replay::protocols::DependencyProviders;
use traffic_model::recording::ProtocolRef;

pub(super) const MAX_TAIL_EVENTS: usize = 32;

#[derive(Default)]
pub(super) struct TransactionTail {
    start: Option<Start>,
    pub(super) possible_commits: Vec<(usize, usize)>,
}

struct Start {
    position: usize,
    sequence: u64,
    complete: bool,
}

impl TransactionTail {
    pub(super) fn is_open(&self) -> bool {
        self.start.is_some()
    }

    pub(super) fn observe(&mut self, position: usize, entry: &Entry, runtime: &SequenceRuntime) {
        if self.start.as_ref().is_some_and(|start| {
            position - start.position > MAX_TAIL_EVENTS
                || entry.event.as_ref().is_some_and(|event| {
                    event.source.kind.is_session_driver_event()
                        || runtime.event_is_gated(event.source.sequence)
                })
        }) {
            self.start = None;
        }
        if let Some(admission) = &entry.admission
            && !admission.emission
        {
            if let Some(start) = self.start.take()
                && start.complete
                && matches!(
                    admission.step,
                    Some(ReplaySessionStep::Continue { end: true, .. })
                )
            {
                self.possible_commits.push((start.position, position));
            }
            if admission.isolated_start
                && admission.step == Some(ReplaySessionStep::Start)
                && !runtime.event_is_gated(admission.sequence)
            {
                self.start = Some(Start {
                    position,
                    sequence: admission.sequence,
                    complete: false,
                });
            }
        } else if let Some(start) = &mut self.start
            && let Some(event) = &entry.event
            && event.source.kind == EventKind::ResponseEnd
            && event.source.dependency_sequence == start.sequence
        {
            start.complete = true;
        }
    }
}

pub(super) fn refine(
    providers: &DependencyProviders,
    entries: &mut [Entry],
    possible_commits: &[(usize, usize)],
) -> Result<()> {
    for &(start, end) in possible_commits {
        let (starts, ends) = entries.split_at_mut(end);
        let write = starts[start].admission.as_mut().expect("transaction start");
        let commit = ends[0].admission.as_mut().expect("transaction end");
        let Some(ReplaySessionStep::Continue { after, end: true }) = &commit.step else {
            continue;
        };
        let metadata = write.reference.load_metadata()?;
        let Some(provider) = providers
            .event_provider(&metadata)
            .and_then(|entry| entry.provider.native_protocol())
        else {
            continue;
        };
        let reference =
            serde_json::from_value::<ProtocolRef>(metadata["capture"]["protocol_ref"].clone())?;
        if reference != *after
            || metadata["server_status_before"]
                .as_u64()
                .is_none_or(|status| status & 1 == 0)
        {
            continue;
        }
        if provider.proves_legacy_autocommit_pair(
            &write.reference.load_value()?,
            &commit.reference.load_value()?,
        ) {
            write.step = Some(ReplaySessionStep::AutocommitWrite);
            commit.step = Some(ReplaySessionStep::AutocommitCommit { after: reference });
        }
    }
    Ok(())
}
