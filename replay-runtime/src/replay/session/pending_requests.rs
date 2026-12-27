//! Live Target observations and their bounded arbitration at one Source slot.
pub(super) mod evidence;
use crate::replay::target_observation::ObservationScope;
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex, Weak},
};

use chrono::{DateTime, Utc};
use tokio::time::Instant;
use traffic_engine_replay::replay::native::{
    diagnosis::CandidateDiagnostics, request::SessionOwner,
};
use traffic_protocol::{
    ProtocolId,
    connection::{Endpoint, RequestSession},
    message::{ProjectedMessage, ProtocolMessage},
};
use traffic_replay::{SequenceRuntime, exchange::REQUEST_MATCH_GRACE};
use uuid::Uuid;

#[derive(Clone)]
pub(in crate::replay) struct PendingCandidate {
    pub message: Arc<dyn ProtocolMessage>,
    pub projection: Option<Arc<ProjectedMessage>>,
    pub observed: DateTime<Utc>,
    pub case: Option<String>,
    pub epoch: u64,
    pub session: Option<Uuid>,
    pub lane: Option<String>,
    pub request_session: Option<RequestSession>,
    pub owner: Option<SessionOwner>,
}

struct Entry {
    protocol: ProtocolId,
    endpoint: Endpoint,
    retained: bool,
    candidate: Option<PendingCandidate>,
    comparisons: Weak<CandidateDiagnostics>,
}

struct Grace {
    head: usize,
    until: Instant,
    runtime: Weak<SequenceRuntime>,
}

struct Arrival {
    at: Instant,
    entry: Entry,
}

#[derive(Default)]
struct Queue {
    scope: ObservationScope,
    arrivals: HashMap<Uuid, Arrival>,
    entries: BTreeMap<(usize, Uuid), Entry>,
    read_slots: BTreeMap<usize, ReadSlot>,
    grace: Option<Grace>,
}

struct ReadSlot {
    observation: Uuid,
    epoch: u64,
}

#[derive(Clone, Default)]
pub(in crate::replay) struct PendingRequests {
    queue: Arc<Mutex<Queue>>,
}

impl std::fmt::Debug for PendingRequests {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingRequests").finish_non_exhaustive()
    }
}

impl PendingRequests {
    pub(in crate::replay) fn set_scope(&self, scope: ObservationScope) {
        self.queue.lock().expect("pending requests").scope = scope;
    }

    // The issuing future owns the input. Publication keeps its projected
    // request visible while the future is preparing evidence or awaiting admission.
    pub(in crate::replay) fn arrive(
        &self,
        id: Uuid,
        protocol: ProtocolId,
        endpoint: &Endpoint,
        candidate: impl FnOnce(&ObservationScope) -> Option<PendingCandidate>,
    ) -> (ObservationScope, Option<ArrivingRequest>) {
        let mut queue = self.queue.lock().expect("pending requests");
        let scope = queue.scope.clone();
        let guard = candidate(&scope).map(|candidate| {
            queue.arrivals.insert(
                id,
                Arrival {
                    at: Instant::now(),
                    entry: Entry {
                        protocol,
                        endpoint: endpoint.clone(),
                        retained: false,
                        candidate: Some(candidate),
                        comparisons: Weak::new(),
                    },
                },
            );
            ArrivingRequest {
                queue: self.queue.clone(),
                id,
            }
        });
        (scope, guard)
    }

    pub(in crate::replay) fn track(
        &self,
        index: usize,
        id: Uuid,
        protocol: ProtocolId,
        endpoint: &Endpoint,
        retained: bool,
        candidate: Option<PendingCandidate>,
    ) -> PendingObservation {
        let key = (index, id);
        self.queue.lock().expect("pending requests").entries.insert(
            key,
            Entry {
                protocol,
                endpoint: endpoint.clone(),
                retained,
                candidate,
                comparisons: Weak::new(),
            },
        );
        PendingObservation {
            queue: self.queue.clone(),
            key,
            read_slot: None,
            started: Instant::now(),
        }
    }

    pub(in crate::replay) fn read_slot_reserved_for_peer(
        &self,
        slot: usize,
        own: Option<Uuid>,
        epoch: u64,
    ) -> bool {
        self.queue
            .lock()
            .expect("pending requests")
            .read_slots
            .get(&slot)
            .is_some_and(|holder| holder.epoch == epoch && Some(holder.observation) != own)
    }

    pub(in crate::replay) fn first_for(
        &self,
        protocol: ProtocolId,
        endpoint: &Endpoint,
    ) -> Option<Uuid> {
        self.queue
            .lock()
            .expect("pending requests")
            .entries
            .iter()
            .find(|(_, entry)| {
                entry.retained && entry.protocol == protocol && entry.endpoint == *endpoint
            })
            .map(|((_, id), _)| *id)
    }

    pub(in crate::replay) fn begin_arbitration(
        &self,
        head: usize,
        later: Option<usize>,
        runtime: &Arc<SequenceRuntime>,
    ) -> Instant {
        let mut queue = self.queue.lock().expect("pending requests");
        if let Some(grace) = &queue.grace
            && grace.head == head
        {
            return grace.until;
        }
        let until = Instant::now() + REQUEST_MATCH_GRACE;
        tracing::debug!(
            head,
            later,
            wait_ms = REQUEST_MATCH_GRACE.as_millis() as u64,
            "opened dependency request arbitration"
        );
        queue.grace = Some(Grace {
            head,
            until,
            runtime: Arc::downgrade(runtime),
        });
        // An already parked request can win immediately, even when this
        // request is the first to discover the ambiguity at the current slot.
        if !queue.entries.is_empty() {
            runtime.wake_requests();
        }
        until
    }

    pub(in crate::replay) fn candidates(
        &self,
        protocol: ProtocolId,
        endpoint: &Endpoint,
        own: Option<Uuid>,
        head: usize,
    ) -> Vec<PendingCandidate> {
        let queue = self.queue.lock().expect("pending requests");
        let cutoff = queue.grace.as_ref().filter(|grace| grace.head == head);
        queue
            .entries
            .iter()
            .map(|((_, id), entry)| (id, entry))
            .chain(
                queue
                    .arrivals
                    .iter()
                    .filter(|(_, arrival)| cutoff.is_none_or(|grace| arrival.at <= grace.until))
                    .map(|(id, arrival)| (id, &arrival.entry)),
            )
            .filter(|(id, entry)| {
                Some(**id) != own && entry.protocol == protocol && entry.endpoint == *endpoint
            })
            .filter_map(|(_, entry)| entry.candidate.clone())
            .collect()
    }
}

impl Queue {
    fn grace_runtime(&mut self) -> Option<Arc<SequenceRuntime>> {
        let grace = self.grace.as_ref()?;
        if let Some(runtime) = grace.runtime.upgrade()
            && runtime
                .expected()
                .is_some_and(|e| e.sequence == grace.head as u64)
        {
            return Some(runtime);
        }
        self.grace = None;
        None
    }
}

pub(in crate::replay) struct ArrivingRequest {
    queue: Arc<Mutex<Queue>>,
    id: Uuid,
}

impl Drop for ArrivingRequest {
    fn drop(&mut self) {
        let wake = {
            let mut queue = self.queue.lock().expect("pending requests");
            queue.arrivals.remove(&self.id);
            queue.grace_runtime()
        };
        if let Some(runtime) = wake {
            runtime.wake_requests();
        }
    }
}

pub(in crate::replay) struct PendingObservation {
    started: Instant,
    queue: Arc<Mutex<Queue>>,
    key: (usize, Uuid),
    read_slot: Option<(usize, Weak<SequenceRuntime>)>,
}

impl PendingObservation {
    /// Only the active request owns the result. A retry or a dropped waiter
    /// releases the old comparison without extending any payload lifetime.
    pub(in crate::replay) fn publish_comparisons(&self, diagnostics: &Arc<CandidateDiagnostics>) {
        if let Some(entry) = self
            .queue
            .lock()
            .expect("pending requests")
            .entries
            .get_mut(&self.key)
        {
            entry.comparisons = Arc::downgrade(diagnostics);
        }
    }

    pub(in crate::replay) fn reserved_read_slot(&self) -> Option<usize> {
        self.read_slot.as_ref().map(|(slot, _)| *slot)
    }

    pub(in crate::replay) fn reserve_read_slot(
        &mut self,
        slot: usize,
        epoch: u64,
        runtime: &Arc<SequenceRuntime>,
    ) -> bool {
        if self.read_slot.is_some() {
            return false;
        }
        let mut queue = self.queue.lock().expect("pending requests");
        if queue
            .read_slots
            .get(&slot)
            .is_some_and(|holder| holder.epoch == epoch)
        {
            return false;
        }
        queue.read_slots.insert(
            slot,
            ReadSlot {
                observation: self.key.1,
                epoch,
            },
        );
        self.read_slot = Some((slot, Arc::downgrade(runtime)));
        true
    }
}

impl std::fmt::Debug for PendingObservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("PendingObservation")
            .field(&self.key)
            .finish()
    }
}

impl Drop for PendingObservation {
    fn drop(&mut self) {
        let mut queue = self.queue.lock().expect("pending requests");
        let entry = queue.entries.remove(&self.key);
        let mut wake = None;
        if let Some((slot, runtime)) = self.read_slot.take()
            && queue
                .read_slots
                .get(&slot)
                .is_some_and(|holder| holder.observation == self.key.1)
        {
            queue.read_slots.remove(&slot);
            wake = runtime.upgrade();
        }
        // A parked winner may be cancelled without advancing the Source.
        let wake = queue.grace_runtime().or(wake);
        drop(queue);
        let elapsed = self.started.elapsed();
        if elapsed >= std::time::Duration::from_secs(1) && entry.is_some_and(|e| e.retained) {
            tracing::info!(target_observation_id = %self.key.1, elapsed_ms = elapsed.as_millis(), "slow Target observation left the pending queue");
        }
        if let Some(runtime) = wake {
            runtime.wake_requests();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_live_waiters_on_the_expected_resource_can_supply_evidence() {
        let pending = PendingRequests::default();
        let cache = ProtocolId::new("redis");
        let sql = ProtocolId::new("mysql");
        let first = Endpoint {
            host: "cache".into(),
            port: 6379,
        };
        let other_port = Endpoint {
            port: 6380,
            ..first.clone()
        };
        let other_host = Endpoint {
            host: "other".into(),
            ..first.clone()
        };
        let track = |index, id, protocol, endpoint: &Endpoint| {
            pending.track(index, id, protocol, endpoint, true, None)
        };
        let _sql = track(0, Uuid::new_v4(), sql, &first);
        let _port = track(1, Uuid::new_v4(), cache, &other_port);
        let _host = track(2, Uuid::new_v4(), cache, &other_host);
        assert_eq!(pending.first_for(cache, &first), None);

        let early = Uuid::new_v4();
        let later = Uuid::new_v4();
        let later_guard = track(4, later, cache, &first);
        let early_guard = track(3, early, cache, &first);
        assert_eq!(pending.first_for(cache, &first), Some(early));
        drop(early_guard);
        assert_eq!(pending.first_for(cache, &first), Some(later));
        drop(later_guard);
        assert_eq!(pending.first_for(cache, &first), None);
    }
}
