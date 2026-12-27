//! Replay the acknowledged lifecycle of each recorded Source wait.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite},
    time::timeout,
};
use traffic_model::observation::{
    RequestScope,
    timer::{SourceTimerEvent, TimerTransition},
};
use traffic_recording_store::session_timeline::timers_for_replay;
use traffic_replay::{EventKind, RecordedTimerGate, SequenceRuntime};

use super::{
    Registration,
    transport::{Completion, FRAME_TIMEOUT, Outcome, read_frame, write_frame},
};

#[derive(Default, Debug)]
pub(super) struct Recorded {
    origin_micros: Option<i64>,
    streams: HashMap<(String, String, String), HashMap<u64, Wait>>,
    claimed: HashSet<u64>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Wait {
    pub(super) register: u64,
    pub(super) finish: u64,
    terminal: TimerTransition,
    final_process_wait: bool,
}

impl Recorded {
    pub(super) fn wall_time(&self, elapsed: u64) -> Result<i64> {
        self.origin_micros
            .context("missing recording clock origin")?
            .checked_add_unsigned(elapsed)
            .context("Source time out of range")
    }

    pub(super) fn load(root: &Path, timer_rows: Option<u64>) -> Result<Self> {
        let mut index = Self {
            origin_micros: traffic_recording_store::session_timeline::clock_origin_micros(root)?,
            ..Self::default()
        };
        let mut pending = HashMap::<_, (u64, SourceTimerEvent)>::new();
        for row in timers_for_replay(root, timer_rows)? {
            let row = row?;
            let id = row.event.context.operation_id;
            if row.event.transition == TimerTransition::Register {
                ensure!(
                    pending.insert(id, (row.sequence, row.event)).is_none(),
                    "duplicate Source timer registration at sequence {}",
                    row.sequence
                );
                continue;
            }
            let (register, start) = pending.remove(&id).with_context(|| {
                format!(
                    "Source timer at sequence {} has no registration",
                    row.sequence
                )
            })?;
            ensure!(
                register < row.sequence
                    && start.context == row.event.context
                    && start.site == row.event.site
                    && start.stream == row.event.stream
                    && start.occurrence == row.event.occurrence,
                "Source timer identity changed at sequence {}",
                row.sequence
            );
            let scope = match start.context.scope {
                RequestScope::Process => super::super::session::TIMER_SCOPE.to_owned(),
                RequestScope::Case { case_id } => case_id.to_string(),
            };
            let wait = Wait {
                register,
                finish: row.sequence,
                terminal: row.event.transition,
                final_process_wait: false,
            };
            ensure!(
                index
                    .streams
                    .entry((scope, start.site, start.stream))
                    .or_default()
                    .insert(start.occurrence, wait)
                    .is_none(),
                "duplicate Source timer occurrence at sequence {register}"
            );
        }
        if !pending.is_empty() {
            let (_, manifest) = crate::dependency_index::recording::manifest(root)?;
            let stop = manifest
                .coverage
                .replay_stop_before
                .filter(|_| !manifest.capture_complete)
                .context("Source timer has no terminal event")?
                .get();
            for (register, start) in pending.into_values() {
                ensure!(register < stop, "timer starts outside replay prefix");
                let scope = match start.context.scope {
                    RequestScope::Process => super::super::session::TIMER_SCOPE.to_owned(),
                    RequestScope::Case { case_id } => case_id.to_string(),
                };
                // The diagnostic prefix ends while this timer is still registered.
                let wait = Wait {
                    register,
                    finish: stop,
                    terminal: TimerTransition::Register,
                    final_process_wait: false,
                };
                ensure!(
                    index
                        .streams
                        .entry((scope, start.site, start.stream))
                        .or_default()
                        .insert(start.occurrence, wait)
                        .is_none(),
                    "duplicate Source timer occurrence at sequence {register}"
                );
            }
        }
        for ((scope, _, _), waits) in &mut index.streams {
            if scope == super::super::session::TIMER_SCOPE
                && let Some(last) = waits.values_mut().max_by_key(|wait| wait.register)
            {
                last.final_process_wait = true;
            }
        }
        Ok(index)
    }

    pub(super) fn gates(&self) -> impl Iterator<Item = (u64, RecordedTimerGate)> + '_ {
        self.streams.iter().flat_map(|((scope, _, _), waits)| {
            let process = scope == super::super::session::TIMER_SCOPE;
            waits.values().flat_map(move |wait| {
                std::iter::once((wait.register, RecordedTimerGate::Registration)).chain(
                    (wait.terminal != TimerTransition::Register).then_some((
                        wait.finish,
                        if process && wait.terminal == TimerTransition::Wake {
                            RecordedTimerGate::ProcessWake
                        } else {
                            RecordedTimerGate::Terminal
                        },
                    )),
                )
            })
        })
    }

    pub(super) fn claim(
        &mut self,
        request: &Registration,
        runtime: &SequenceRuntime,
    ) -> Result<Option<Wait>> {
        let key = (
            request.case_id.clone(),
            request.site.clone(),
            request.stream.clone(),
        );
        let Some(waits) = self.streams.get(&key) else {
            return Ok(None);
        };
        // A final recorded wake can race Target shutdown. Only a new process
        // sleep beyond that stream may use the normal shutdown clock.
        let wait = waits.get(&request.occurrence);
        if wait.is_none()
            && request.case_id == super::super::session::TIMER_SCOPE
            && runtime.session_stopped()
            && let Some((&last, wait)) = waits.iter().max_by_key(|(occurrence, _)| *occurrence)
            && request.occurrence > last
            && wait.terminal == TimerTransition::Wake
            && self.claimed.contains(&wait.register)
        {
            return Ok(None);
        }
        let wait = *wait.with_context(|| {
            format!(
                "unexpected Target timer occurrence {} at {} ({})",
                request.occurrence, request.site, request.stream,
            )
        })?;
        ensure!(
            self.claimed.insert(wait.register),
            "duplicate Target timer registration for Source sequence {}",
            wait.register
        );
        Ok(Some(wait))
    }
}

impl Wait {
    pub(super) async fn drive(
        self,
        sequence: &SequenceRuntime,
        read: &mut (impl AsyncBufRead + Unpin),
        write: &mut (impl AsyncWrite + Unpin),
    ) -> Result<()> {
        let cancelled = wait_or_cancel(sequence, self.register, read).await?;
        if self.terminal == TimerTransition::Register {
            ensure!(
                !cancelled,
                "Target cancelled an open timer before registration"
            );
            sequence.release_event_gate(self.register)?;
            // No terminal gate or synthetic wake. Hold the socket until teardown.
            ensure!(
                read.fill_buf().await?.is_empty(),
                "unexpected frame from open timer"
            );
            return Ok(());
        }
        ensure!(
            !cancelled || self.terminal == TimerTransition::Cancel,
            "Target cancelled a timer that woke in Source at sequence {}",
            self.finish
        );
        if cancelled {
            frontier(sequence, self.register).await?;
        }
        sequence.release_event_gate(self.register)?;
        if self.terminal == TimerTransition::Cancel {
            if !cancelled {
                ensure!(
                    read.fill_buf().await?.is_empty(),
                    "unexpected frame before timer cancellation"
                );
            }
            frontier(sequence, self.finish).await?;
        } else if wait_or_cancel(sequence, self.finish, read).await? {
            // Shutdown order can differ across runtimes. A final process wake
            // may lose to cancellation, but never advance past intervening I/O.
            ensure!(
                self.final_process_wait && sequence.session_stopped(),
                "Target cancelled a timer that woke in Source at sequence {}",
                self.finish
            );
            frontier(sequence, self.finish).await?;
        } else {
            timeout(FRAME_TIMEOUT, write_frame(write, &Outcome::Wake)).await??;
            let Completion::End = timeout(FRAME_TIMEOUT, read_frame(read)).await??;
        }
        sequence.release_event_gate(self.finish)?;
        Ok(())
    }
}

async fn wait_or_cancel(
    sequence: &SequenceRuntime,
    at: u64,
    read: &mut (impl AsyncBufRead + Unpin),
) -> Result<bool> {
    tokio::select! {
        biased;
        frame = read.fill_buf() => {
            ensure!(frame?.is_empty(), "unexpected frame from Target timer");
            Ok(true)
        }
        reached = frontier(sequence, at) => {
            reached?;
            Ok(false)
        }
    }
}

async fn frontier(sequence: &SequenceRuntime, at: u64) -> Result<()> {
    while let Some(wait) = sequence.wait_for_frontier(at) {
        wait.changed().await;
    }
    ensure!(
        !sequence.failed()
            && sequence.expected().is_some_and(|event| {
                event.sequence == at && event.kind == EventKind::TimerAnchor
            }),
        "Source timer sequence {at} is no longer at the Replay frontier"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{BufReader, duplex, split};
    use traffic_replay::{SourceEvent, StreamEvent};

    fn event(sequence: u64, kind: EventKind) -> StreamEvent {
        StreamEvent {
            source: SourceEvent {
                sequence,
                kind,
                offset_micros: sequence,
                dependency_sequence: 0,
            },
            receipt_start: None,
        }
    }

    #[test]
    fn open_prefix_timer_only_gates_registration() {
        let mut timers = Recorded::default();
        timers.streams.insert(
            ("case".into(), "poll".into(), "stream".into()),
            HashMap::from([(
                1,
                Wait {
                    register: 7,
                    finish: 12,
                    terminal: TimerTransition::Register,
                    final_process_wait: false,
                },
            )]),
        );
        assert_eq!(timers.gates().map(|(seq, _)| seq).collect::<Vec<_>>(), [7]);
    }

    #[tokio::test]
    async fn shutdown_only_relaxes_process_sleeps_beyond_the_last_wake() -> Result<()> {
        let runtime = SequenceRuntime::streaming_session_with_timers(Some(Duration::ZERO), [], []);
        runtime.push_stream(
            vec![
                event(1, EventKind::SessionSourceStart),
                event(2, EventKind::SessionReady),
                event(3, EventKind::SessionStop),
                event(4, EventKind::SessionSourceExit),
            ],
            true,
        )?;
        let mut timers = Recorded::default();
        let mut request = Registration {
            version: 1,
            case_id: "session".into(),
            site: "poll".into(),
            stream: "worker".into(),
            occurrence: 2,
            consumed_through: 0,
            delay_micros: Some(100),
        };
        for (scope, stream, terminal, register) in [
            ("session", "worker", TimerTransition::Wake, 1),
            ("case", "worker", TimerTransition::Wake, 2),
            ("session", "other", TimerTransition::Cancel, 3),
        ] {
            let key = (scope.into(), request.site.clone(), stream.into());
            timers.streams.insert(
                key,
                HashMap::from([(
                    1,
                    Wait {
                        register,
                        finish: register + 1,
                        terminal,
                        final_process_wait: false,
                    },
                )]),
            );
        }
        runtime.commit_driver(1)?;
        runtime.commit_driver(2)?;
        assert!(timers.claim(&request, &runtime).is_err());
        runtime.commit_driver(3)?;
        for (scope, stream, allowed) in [
            ("session", "worker", true),
            ("case", "worker", false),
            ("session", "other", false),
        ] {
            request.case_id = scope.into();
            request.stream = stream.into();
            request.occurrence = 2;
            assert!(timers.claim(&request, &runtime).is_err());
            request.occurrence = 1;
            assert!(timers.claim(&request, &runtime)?.is_some());
            assert!(timers.claim(&request, &runtime).is_err());
            request.occurrence = 2;
            assert_eq!(
                matches!(timers.claim(&request, &runtime), Ok(None)),
                allowed
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn process_clock_samples_delivered_events_without_advancing() -> Result<()> {
        let runtime = SequenceRuntime::streaming_session_with_timers(Some(Duration::ZERO), [], []);
        runtime.push_stream(
            vec![
                event(1, EventKind::SessionSourceStart),
                event(2, EventKind::SessionReady),
                event(3, EventKind::SessionStop),
                event(4, EventKind::SessionSourceExit),
            ],
            true,
        )?;
        let clock = Recorded {
            origin_micros: Some(86_399_999_999),
            ..Default::default()
        };
        assert_eq!(
            clock.wall_time(runtime.elapsed_source_micros())?,
            86_399_999_999
        );
        runtime.commit_driver(1)?;
        assert_eq!(
            clock.wall_time(runtime.elapsed_source_micros())?,
            86_400_000_000
        );
        assert_eq!(runtime.progress().last_sequence, Some(1));
        assert!(Recorded::default().wall_time(1).is_err());
        assert!(clock.wall_time(u64::MAX).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn recorded_wake_waits_for_frontier_and_cancel_is_checked_after_stop() -> Result<()> {
        timeout(Duration::from_secs(2), async {
            let runtime = SequenceRuntime::streaming_session_with_timers(
                Some(Duration::ZERO),
                [],
                [
                    (2, RecordedTimerGate::Registration),
                    (3, RecordedTimerGate::Registration),
                    (5, RecordedTimerGate::Terminal),
                    (7, RecordedTimerGate::Terminal),
                ],
            );
            runtime.push_stream(
                vec![
                    event(1, EventKind::SessionSourceStart),
                    event(2, EventKind::TimerAnchor),
                    event(3, EventKind::TimerAnchor),
                    event(4, EventKind::SessionReady),
                    event(5, EventKind::TimerAnchor),
                    event(6, EventKind::SessionStop),
                    event(7, EventKind::TimerAnchor),
                    event(8, EventKind::SessionSourceExit),
                ],
                true,
            )?;
            let wake = Wait {
                register: 2,
                finish: 5,
                terminal: TimerTransition::Wake,
                final_process_wait: false,
            };
            let cancel = Wait {
                register: 3,
                finish: 7,
                terminal: TimerTransition::Cancel,
                final_process_wait: false,
            };
            let (cancel_target, cancel_engine) = duplex(256);
            let (wake_target, wake_engine) = duplex(256);
            let (cancel_read, mut cancel_write) = split(cancel_engine);
            let (wake_read, mut wake_write) = split(wake_engine);
            let shared = runtime.clone();
            let cancelled = tokio::spawn(async move {
                cancel
                    .drive(&shared, &mut BufReader::new(cancel_read), &mut cancel_write)
                    .await
            });
            let shared = runtime.clone();
            let woken = tokio::spawn(async move {
                wake.drive(&shared, &mut BufReader::new(wake_read), &mut wake_write)
                    .await
            });
            let mut target = BufReader::new(wake_target);
            runtime.commit_driver(1)?;
            frontier_at(&runtime, 4).await;
            assert!(runtime.event_is_gated(5));
            runtime.commit_driver(4)?;
            assert_eq!(read_frame::<Outcome>(&mut target).await?, Outcome::Wake);
            assert!(runtime.event_is_gated(5));
            write_frame(target.get_mut(), &Completion::End).await?;
            woken.await??;
            runtime.commit_driver(6)?;
            assert!(runtime.event_is_gated(7));
            drop(cancel_target);
            cancelled.await??;
            runtime.commit_driver(8)?;
            assert!(runtime.complete());
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn only_final_process_wait_can_end_early_after_stop() -> Result<()> {
        for (last, stopped) in [(false, true), (true, false), (true, true)] {
            let runtime = SequenceRuntime::streaming_session_with_timers(
                Some(Duration::ZERO),
                [],
                [
                    (3, RecordedTimerGate::Registration),
                    (5, RecordedTimerGate::ProcessWake),
                ],
            );
            runtime.push_stream(
                vec![
                    event(1, EventKind::SessionSourceStart),
                    event(2, EventKind::SessionReady),
                    event(3, EventKind::TimerAnchor),
                    event(4, EventKind::SessionStop),
                    event(5, EventKind::TimerAnchor),
                    event(6, EventKind::SessionSourceExit),
                ],
                true,
            )?;
            runtime.commit_driver(1)?;
            runtime.commit_driver(2)?;
            let (target, engine) = duplex(256);
            let (read, mut write) = split(engine);
            let shared = runtime.clone();
            let worker = tokio::spawn(async move {
                Wait {
                    register: 3,
                    finish: 5,
                    terminal: TimerTransition::Wake,
                    final_process_wait: last,
                }
                .drive(&shared, &mut BufReader::new(read), &mut write)
                .await
            });
            frontier_at(&runtime, 4).await;
            if stopped {
                runtime.commit_driver(4)?;
            }
            drop(target);
            let result = timeout(Duration::from_secs(2), worker).await??;
            assert_eq!(result.is_ok(), last && stopped, "{result:?}");
        }
        Ok(())
    }

    async fn frontier_at(runtime: &SequenceRuntime, sequence: u64) {
        while let Some(wait) = runtime.wait_for_frontier(sequence) {
            wait.changed().await;
        }
        assert_eq!(
            runtime.expected().map(|event| event.sequence),
            Some(sequence)
        );
    }
}
