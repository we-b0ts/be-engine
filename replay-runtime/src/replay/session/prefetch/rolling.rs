//! Keep prepared streaming responses by exchange until their own delivery.
use std::collections::HashSet;

use super::*;

// Source can read past the prepared window while looking for a request match.
// Keep those inexpensive descriptors until a worker has room for their bytes.
const MAX_QUEUED_RESPONSES: usize = 4096;

#[derive(Default)]
pub(super) struct Cache {
    queued: BTreeMap<usize, ResponsePreparation>,
    loading: HashSet<usize>,
    ready: HashMap<usize, Option<LoadedResponse>>,
}

impl Cache {
    fn contains(&self, index: usize) -> bool {
        self.queued.contains_key(&index)
            || self.loading.contains(&index)
            || self.ready.contains_key(&index)
    }

    fn take_work(&mut self) -> Vec<ScheduledResponse> {
        let slots = WINDOW - self.loading.len() - self.ready.len();
        let count = self.queued.len().min(READ_BATCH).min(slots);
        let mut batch = Vec::with_capacity(count);
        for _ in 0..count {
            let (index, response) = self.queued.pop_first().expect("queued response");
            self.loading.insert(index);
            batch.push((index, response));
        }
        batch
    }
}

pub(super) fn submit(shared: &Shared, responses: Vec<ScheduledResponse>) {
    if responses.is_empty() {
        return;
    }
    let mut state = shared.state.lock().expect("response prefetch poisoned");
    if state.closed {
        return;
    }
    let cache = &mut state.rolling;
    for (index, response) in responses {
        if cache.contains(index) {
            continue;
        }
        if cache.queued.len() < MAX_QUEUED_RESPONSES {
            cache.queued.insert(index, response);
        } else {
            shared.skipped_submissions.fetch_add(1, Ordering::Relaxed);
        }
    }
    let has_work = !cache.queued.is_empty();
    drop(state);
    if has_work {
        shared.refill.notify_one();
    }
}

pub(super) fn take(shared: &Shared, index: usize) -> Result<Option<LoadedResponse>> {
    let mut state = shared.state.lock().expect("response prefetch poisoned");
    ensure!(
        !state.closed,
        "Session ended before prefetched response was delivered"
    );
    let response = match state.rolling.ready.remove(&index) {
        Some(Some(response)) => {
            state.release(Some(&response));
            state.record_hit(&response);
            Some(response)
        }
        Some(None) => {
            state.misses += 1;
            None
        }
        None => {
            let pending = state.rolling.queued.remove(&index).is_some()
                || state.rolling.loading.remove(&index);
            let counter = if pending {
                &shared.pending_takes
            } else {
                &shared.unscheduled_takes
            };
            counter.fetch_add(1, Ordering::Relaxed);
            None
        }
    };
    let refill = !state.rolling.queued.is_empty();
    drop(state);
    if refill {
        shared.refill.notify_one();
    }
    Ok(response)
}

pub(super) fn take_ready_batch<T>(
    shared: &Shared,
    indices: impl IntoIterator<Item = usize>,
    mut accept: impl FnMut(usize, &LoadedResponse) -> Option<T>,
) -> Vec<(usize, LoadedResponse, T)> {
    let mut state = shared.state.lock().expect("response prefetch poisoned");
    if state.closed {
        return Vec::new();
    }
    // The caller already established the contiguous Source event prefix.
    // Request admission order may differ from the order of those deliveries.
    let mut batch = Vec::new();
    for index in indices.into_iter().take(READ_BATCH) {
        let Some(Some(response)) = state.rolling.ready.get(&index) else {
            break;
        };
        let Some(value) = accept(index, response) else {
            break;
        };
        let response = state
            .rolling
            .ready
            .remove(&index)
            .flatten()
            .expect("checked under prefetch lock");
        state.release(Some(&response));
        state.record_hit(&response);
        batch.push((index, response, value));
    }
    let refill = !batch.is_empty() && !state.rolling.queued.is_empty();
    drop(state);
    if refill {
        shared.refill.notify_one();
    }
    batch
}

pub(super) async fn produce(shared: Arc<Shared>) {
    let mut workers = JoinSet::new();
    loop {
        let refill = shared.refill.notified();
        let batch = {
            let mut state = shared.state.lock().expect("response prefetch poisoned");
            if state.closed {
                return;
            }
            if workers.len() < PARALLEL_BATCHES && state.bytes < MAX_BYTES {
                state.rolling.take_work()
            } else {
                Vec::new()
            }
        };
        if !batch.is_empty() {
            let worker = shared.clone();
            workers.spawn_blocking(move || load_batch(&worker, batch));
            continue;
        }
        tokio::select! {
            () = refill => {}
            joined = workers.join_next(), if !workers.is_empty() => {
                if let Some(Err(error)) = joined {
                    tracing::debug!(%error, "rolling response prefetch worker stopped");
                }
            }
        }
    }
}

fn load_batch(shared: &Shared, batch: Vec<ScheduledResponse>) {
    for (index, preparation) in batch {
        let available = {
            let state = shared.state.lock().expect("response prefetch poisoned");
            if state.closed {
                return;
            }
            if !state.rolling.loading.contains(&index) {
                continue;
            }
            MAX_BYTES - state.bytes
        };
        let response = if available != 0 {
            preparation.load(available).ok().flatten()
        } else {
            None
        };
        let mut state = shared.state.lock().expect("response prefetch poisoned");
        if !state.rolling.loading.remove(&index) {
            shared
                .discarded_after_take
                .fetch_add(usize::from(response.is_some()), Ordering::Relaxed);
            continue;
        }
        let response = response
            .filter(|response| response.prefetch_retained_bytes() <= MAX_BYTES - state.bytes);
        state.bytes += response
            .as_ref()
            .map_or(0, LoadedResponse::prefetch_retained_bytes);
        state.peak_bytes = state.peak_bytes.max(state.bytes);
        state.rolling.ready.insert(index, response);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replay::session::prefetch::tests::stored_response;
    use std::time::Duration;

    #[tokio::test]
    async fn rolling_workers_keep_the_backlog_and_deliver_out_of_admission_order() {
        let queue = Responses::rolling();
        let count = PARALLEL_BATCHES * READ_BATCH + 4;
        queue.submit(
            (0..count)
                .map(|index| (index, stored_response(1)))
                .collect(),
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while queue.shared.state.lock().unwrap().rolling.ready.len() != count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        assert!(queue.take(count - 1).await.unwrap().is_some());
        let batch = queue.take_ready_batch([3, 5, 9], |_, _| Some(()));
        assert_eq!(
            batch
                .into_iter()
                .map(|(index, _, _)| index)
                .collect::<Vec<_>>(),
            [3, 5, 9]
        );
        assert!(queue.take(0).await.unwrap().is_some());
        assert!(queue.take(count - 1).await.unwrap().is_none());
        assert_eq!(queue.shared.state.lock().unwrap().bytes, count - 5);
    }

    #[test]
    fn rolling_prefetch_does_not_wait_for_an_unprepared_reply() {
        let shared = Shared::default();
        submit(
            &shared,
            vec![(0, stored_response(1)), (2, stored_response(1))],
        );
        let work = shared.state.lock().unwrap().rolling.take_work();
        assert!(take(&shared, 0).unwrap().is_none());
        load_batch(&shared, work);
        assert!(take(&shared, 2).unwrap().is_some());
        assert_eq!(shared.pending_takes.load(Ordering::Relaxed), 1);
        assert_eq!(shared.state.lock().unwrap().bytes, 0);
    }

    #[test]
    fn source_lookahead_waits_for_space_in_the_prepared_window() {
        let shared = Shared::default();
        let count = WINDOW + READ_BATCH;
        submit(
            &shared,
            (0..count)
                .map(|index| (index, stored_response(1)))
                .collect(),
        );
        for _ in (0..WINDOW).step_by(READ_BATCH) {
            let work = shared.state.lock().unwrap().rolling.take_work();
            load_batch(&shared, work);
        }
        {
            let mut state = shared.state.lock().unwrap();
            assert_eq!(state.rolling.queued.len(), READ_BATCH);
            assert!(state.rolling.take_work().is_empty());
        }
        assert_eq!(shared.skipped_submissions.load(Ordering::Relaxed), 0);
        assert!(take(&shared, 0).unwrap().is_some());
        let work = shared.state.lock().unwrap().rolling.take_work();
        assert_eq!(work.len(), 1);
        assert_eq!(work[0].0, WINDOW);
        load_batch(&shared, work);
        assert!(take(&shared, WINDOW).unwrap().is_some());
    }
}
