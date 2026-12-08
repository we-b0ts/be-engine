//! Decode independent batches ahead of ordered Source registration.
use super::{Entry, PreparedAdmission, RecordSource};
use std::sync::Arc;
use tokio::task::JoinHandle;
use traffic_engine_replay::protocols::DependencyProviders;

const MIN_PARALLEL_ADMISSIONS: usize = 8;

type Failure = (Option<u64>, anyhow::Error);

struct Chunk {
    entries: Vec<Entry<PreparedAdmission>>,
    failure: Option<Failure>,
}

pub(super) struct Window {
    prefix: Chunk,
    suffix: Option<(u64, JoinHandle<Chunk>)>,
}

impl Window {
    pub(super) fn start(
        mut entries: Vec<Entry>,
        providers: &Arc<DependencyProviders>,
        reader: Option<&Arc<RecordSource>>,
    ) -> Self {
        let suffix = reader.and_then(|reader| {
            let (split, sequence) = split_point(&entries)?;
            let entries = entries.split_off(split);
            let reader = reader.clone();
            let providers = providers.clone();
            Some((
                sequence,
                tokio::task::spawn_blocking(move || prepare(entries, &providers, Some(&reader))),
            ))
        });
        Self {
            prefix: prepare(entries, providers, None),
            suffix,
        }
    }

    pub(super) async fn finish(self) -> (Vec<Entry<PreparedAdmission>>, Option<Failure>) {
        let Self { mut prefix, suffix } = self;
        if let Some((sequence, task)) = suffix {
            match task.await {
                Ok(mut chunk) if prefix.failure.is_none() => {
                    prefix.entries.append(&mut chunk.entries);
                    prefix.failure = chunk.failure;
                }
                Err(error) if prefix.failure.is_none() => {
                    prefix.failure = Some((Some(sequence), error.into()));
                }
                _ => {}
            }
        }
        (prefix.entries, prefix.failure)
    }
}

fn split_point(entries: &[Entry]) -> Option<(usize, u64)> {
    let total = entries
        .iter()
        .filter(|entry| entry.admission.is_some())
        .count();
    if total < MIN_PARALLEL_ADMISSIONS {
        return None;
    }
    entries
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| {
            entry
                .admission
                .as_ref()
                .map(|admission| (index, admission.sequence))
        })
        .nth(total / 2)
}

fn prepare(
    entries: Vec<Entry>,
    providers: &DependencyProviders,
    reader: Option<&Arc<RecordSource>>,
) -> Chunk {
    let mut ready = Vec::with_capacity(entries.len());
    for Entry { event, admission } in entries {
        let admission = match admission {
            Some(admission) => {
                let sequence = admission.sequence;
                match admission.prepare(providers, reader) {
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
