//! Decode independent batches ahead of ordered Source registration.
use super::{Entry, PreparedAdmission, RecordSource};
use std::{collections::BTreeMap, path::PathBuf, sync::Arc, time::Duration};
use tokio::task::JoinHandle;
use traffic_engine_replay::{protocols::DependencyProviders, replay::native::SourcePreparation};
use traffic_recording_store::session::ownership::CaseOwner;
use uuid::Uuid;

const ADMISSIONS_PER_WORKER: usize = 4;

type Failure = (Option<u64>, anyhow::Error);

struct Chunk {
    entries: Vec<Entry<PreparedAdmission>>,
    failure: Option<Failure>,
}

pub(super) struct Inputs {
    pub(super) providers: Arc<DependencyProviders>,
    pub(super) native: SourcePreparation,
    pub(super) root: PathBuf,
    pub(super) task_ownership: BTreeMap<Uuid, CaseOwner>,
}

#[derive(Default)]
pub(super) struct Timing {
    windows: usize,
    chunks: usize,
    window: Duration,
    preparation_wait: Duration,
    lock_wait: Duration,
    lock_hold: Duration,
}

impl Timing {
    pub(super) fn window(&mut self, elapsed: Duration) {
        self.windows += 1;
        self.window += elapsed;
    }

    pub(super) fn prepared(&mut self, elapsed: Duration) {
        self.chunks += 1;
        self.preparation_wait += elapsed;
    }

    pub(super) fn lock_wait(&mut self, elapsed: Duration) {
        self.lock_wait += elapsed;
    }

    pub(super) fn lock_hold(&mut self, elapsed: Duration) {
        self.lock_hold += elapsed;
    }
}

impl Drop for Timing {
    fn drop(&mut self) {
        if self.windows != 0 {
            tracing::info!(
                windows = self.windows,
                chunks = self.chunks,
                window_ms = self.window.as_millis() as u64,
                preparation_wait_ms = self.preparation_wait.as_millis() as u64,
                lock_wait_ms = self.lock_wait.as_millis() as u64,
                lock_hold_ms = self.lock_hold.as_millis() as u64,
                "Session Source preparation"
            );
        }
    }
}

pub(super) struct Window {
    prefix: Option<Chunk>,
    suffixes: Vec<(u64, JoinHandle<Chunk>)>,
}

impl Window {
    pub(super) fn start(
        mut entries: Vec<Entry>,
        inputs: &Arc<Inputs>,
        readers: &[Arc<RecordSource>],
    ) -> Self {
        let splits = split_points(&entries, readers.len() + 1);
        let mut suffixes = Vec::with_capacity(splits.len());
        for ((split, sequence), reader) in splits.into_iter().zip(readers).rev() {
            let part = entries.split_off(split);
            let reader = reader.clone();
            let inputs = inputs.clone();
            suffixes.push((
                sequence,
                tokio::task::spawn_blocking(move || prepare(part, &inputs, Some(&reader))),
            ));
        }
        Self {
            prefix: Some(prepare(entries, inputs, None)),
            suffixes,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.prefix.is_none() && self.suffixes.is_empty()
    }

    pub(super) async fn next(
        &mut self,
    ) -> Option<(Vec<Entry<PreparedAdmission>>, Option<Failure>)> {
        let mut prefix = match self.prefix.take() {
            Some(prefix) => prefix,
            None => self.join_next().await?,
        };
        while prefix.failure.is_none()
            && self
                .suffixes
                .last()
                .is_some_and(|(_, task)| task.is_finished())
        {
            let mut chunk = self
                .join_next()
                .await
                .expect("ready Source preparation chunk");
            prefix.entries.append(&mut chunk.entries);
            prefix.failure = chunk.failure;
        }
        Some((prefix.entries, prefix.failure))
    }

    async fn join_next(&mut self) -> Option<Chunk> {
        let (sequence, task) = self.suffixes.pop()?;
        Some(match task.await {
            Ok(chunk) => chunk,
            Err(error) => Chunk {
                entries: Vec::new(),
                failure: Some((Some(sequence), error.into())),
            },
        })
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        for (_, task) in &self.suffixes {
            task.abort();
        }
    }
}

fn split_points(entries: &[Entry], max_workers: usize) -> Vec<(usize, u64)> {
    let total = entries
        .iter()
        .filter(|entry| entry.admission.is_some())
        .count();
    let workers = (total / ADMISSIONS_PER_WORKER).clamp(1, max_workers);
    let mut admissions = entries.iter().enumerate().filter_map(|(index, entry)| {
        entry
            .admission
            .as_ref()
            .map(|admission| (index, admission.sequence))
    });
    let mut passed = 0;
    (1..workers)
        .map(|worker| {
            let split = total * worker / workers;
            let point = admissions
                .nth(split - passed)
                .expect("Source admission at split");
            passed = split + 1;
            point
        })
        .collect()
}

fn prepare(entries: Vec<Entry>, inputs: &Inputs, reader: Option<&Arc<RecordSource>>) -> Chunk {
    let mut ready = Vec::with_capacity(entries.len());
    for Entry { event, admission } in entries {
        let admission = match admission {
            Some(admission) => {
                let sequence = admission.sequence;
                match admission.prepare(inputs, reader) {
                    Ok(prepared) => Some(prepared),
                    Err(error) => {
                        return Chunk {
                            entries: ready,
                            failure: Some((Some(sequence), error)),
                        };
                    }
                }
            }
            None => None,
        };
        ready.push(Entry { event, admission });
    }
    Chunk {
        entries: ready,
        failure: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use traffic_replay::{EventKind, SourceEvent, StreamEvent};

    fn chunk(sequence: u64) -> Chunk {
        Chunk {
            entries: vec![Entry {
                event: Some(StreamEvent {
                    source: SourceEvent {
                        sequence,
                        dependency_sequence: 0,
                        offset_micros: sequence,
                        kind: EventKind::TimerAnchor,
                    },
                    receipt_start: None,
                }),
                admission: None,
            }],
            failure: None,
        }
    }

    #[tokio::test]
    async fn publishes_the_ready_prefix_before_waiting_for_later_work() {
        let (release, blocked) = tokio::sync::oneshot::channel();
        let mut window = Window {
            prefix: Some(chunk(1)),
            suffixes: vec![
                (3, tokio::spawn(async { chunk(3) })),
                (
                    2,
                    tokio::spawn(async {
                        blocked.await.unwrap();
                        chunk(2)
                    }),
                ),
            ],
        };
        let (entries, failure) = tokio::time::timeout(Duration::from_secs(1), window.next())
            .await
            .expect("ready prefix was held behind pending work")
            .unwrap();
        assert!(failure.is_none());
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].event.unwrap().source.sequence, 1);

        release.send(()).unwrap();
        let mut remaining = Vec::new();
        while let Some((entries, failure)) = window.next().await {
            assert!(failure.is_none());
            remaining.extend(
                entries
                    .into_iter()
                    .map(|entry| entry.event.unwrap().source.sequence),
            );
        }
        assert_eq!(remaining, [2, 3]);
    }
}
