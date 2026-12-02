//! A Source-head match releases only earlier requests on the same FIFO wire.
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::SystemTime,
};

use crate::SequenceRuntime;
use traffic_protocol::message::ProtocolMessage;

pub struct FifoConnection {
    runtime: Arc<SequenceRuntime>,
    wire: Mutex<Wire>,
}

#[derive(Default)]
struct Wire {
    next: u64,
    outstanding: BTreeMap<u64, Option<Decoded>>,
    anchor: Option<(u64, usize)>,
}

struct Decoded {
    input: FifoInput,
    watched: bool,
}

#[derive(Clone)]
pub struct FifoInput {
    pub ordinal: u64,
    pub observed: SystemTime,
    pub message: Arc<dyn ProtocolMessage>,
}

impl Wire {
    fn first(&self) -> Option<u64> {
        self.outstanding
            .first_key_value()
            .map(|(&ordinal, _)| ordinal)
    }

    fn observed(&mut self, ordinal: u64) -> bool {
        self.outstanding
            .get_mut(&ordinal)
            .and_then(Option::take)
            .is_some_and(|peer| peer.watched)
    }
}

impl FifoConnection {
    pub fn new(runtime: Arc<SequenceRuntime>) -> Arc<Self> {
        Arc::new(Self {
            runtime,
            wire: Mutex::default(),
        })
    }

    /// Called in wire order, before the admission futures can race.
    pub fn request(self: &Arc<Self>) -> FifoRequest {
        self.reserve(None)
    }

    pub fn decoded_request(
        self: &Arc<Self>,
        message: Arc<dyn ProtocolMessage>,
        observed: SystemTime,
    ) -> FifoRequest {
        self.reserve(Some((message, observed)))
    }

    fn reserve(
        self: &Arc<Self>,
        input: Option<(Arc<dyn ProtocolMessage>, SystemTime)>,
    ) -> FifoRequest {
        let mut wire = self.wire.lock().expect("FIFO wire");
        let ordinal = wire.next;
        wire.next = ordinal
            .checked_add(1)
            .expect("FIFO request ordinal exhausted");
        wire.outstanding.insert(
            ordinal,
            input.map(|(message, observed)| Decoded {
                input: FifoInput {
                    ordinal,
                    observed,
                    message,
                },
                watched: false,
            }),
        );
        FifoRequest {
            wire: self.clone(),
            ordinal,
        }
    }
}

pub struct FifoRequest {
    wire: Arc<FifoConnection>,
    ordinal: u64,
}

impl FifoRequest {
    /// Exact competitors already decoded from this wire can precede their
    /// first admission poll. Ordinary parked requests have their own queue.
    pub fn unobserved_peers(&self) -> Vec<FifoInput> {
        self.wire
            .wire
            .lock()
            .expect("FIFO wire")
            .outstanding
            .values()
            .flatten()
            .filter(|peer| peer.input.ordinal != self.ordinal)
            .map(|peer| peer.input.clone())
            .collect()
    }

    pub fn wait_for_observation(&self, ordinal: u64) -> bool {
        let mut wire = self.wire.wire.lock().expect("FIFO wire");
        if let Some(Some(peer)) = wire.outstanding.get_mut(&ordinal) {
            peer.watched = true;
            return true;
        }
        false
    }

    pub fn observed(&self) {
        if self
            .wire
            .wire
            .lock()
            .expect("FIFO wire")
            .observed(self.ordinal)
        {
            self.wire.runtime.wake_requests();
        }
    }

    /// Only the front request can publish a reply without a later FIFO anchor.
    pub fn is_front(&self) -> bool {
        self.wire.wire.lock().expect("FIFO wire").first() == Some(self.ordinal)
    }

    pub fn matched_head(&self, source: usize) {
        let mut wire = self.wire.wire.lock().expect("FIFO wire");
        let watched = wire.observed(self.ordinal);
        let anchor = wire.first().is_some_and(|first| first < self.ordinal)
            && wire
                .anchor
                .is_none_or(|(through, _)| through < self.ordinal);
        if anchor {
            wire.anchor = Some((self.ordinal, source));
        }
        if anchor || watched {
            drop(wire);
            // Admitting the head can move straight to its output. An ordinary
            // request waiter otherwise sleeps until the next Source request.
            self.wire.runtime.wake_requests();
        }
    }

    pub fn predecessor_of(&self) -> Option<usize> {
        let wire = self.wire.wire.lock().expect("FIFO wire");
        let (through, source) = wire.anchor?;
        (self.ordinal < through && wire.first() == Some(self.ordinal)).then_some(source)
    }

    pub fn reply_authorized(&self) -> bool {
        let wire = self.wire.wire.lock().expect("FIFO wire");
        wire.anchor
            .is_some_and(|(through, _)| self.ordinal <= through)
    }
}

impl Drop for FifoRequest {
    fn drop(&mut self) {
        let mut wire = self.wire.wire.lock().expect("FIFO wire");
        let first = wire.first() == Some(self.ordinal);
        let decoded = wire.outstanding.remove(&self.ordinal).flatten();
        if let Some((through, _)) = wire.anchor
            && wire.first().is_none_or(|next| next > through)
        {
            wire.anchor = None;
        }
        if !wire.outstanding.is_empty() && (first || decoded.is_some_and(|peer| peer.watched)) {
            drop(wire);
            self.wire.runtime.wake_requests();
        }
    }
}
