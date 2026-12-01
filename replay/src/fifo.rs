//! A Source-head match releases only earlier requests on the same FIFO wire.
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};

use crate::SequenceRuntime;

pub struct FifoConnection {
    runtime: Arc<SequenceRuntime>,
    wire: Mutex<Wire>,
}

#[derive(Default)]
struct Wire {
    next: u64,
    outstanding: BTreeSet<u64>,
    anchor: Option<(u64, usize)>,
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
        let mut wire = self.wire.lock().expect("FIFO wire");
        let ordinal = wire.next;
        wire.next = ordinal
            .checked_add(1)
            .expect("FIFO request ordinal exhausted");
        wire.outstanding.insert(ordinal);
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
    pub fn matched_head(&self, source: usize) {
        let mut wire = self.wire.wire.lock().expect("FIFO wire");
        if wire
            .outstanding
            .first()
            .is_some_and(|first| *first < self.ordinal)
            && wire
                .anchor
                .is_none_or(|(through, _)| through < self.ordinal)
        {
            wire.anchor = Some((self.ordinal, source));
            drop(wire);
            // Admitting the head can move straight to its output. An ordinary
            // request waiter otherwise sleeps until the next Source request.
            self.wire.runtime.wake_requests();
        }
    }

    pub fn predecessor_of(&self) -> Option<usize> {
        let wire = self.wire.wire.lock().expect("FIFO wire");
        let (through, source) = wire.anchor?;
        (self.ordinal < through && wire.outstanding.first() == Some(&self.ordinal))
            .then_some(source)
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
        let first = wire.outstanding.first() == Some(&self.ordinal);
        wire.outstanding.remove(&self.ordinal);
        if let Some((through, _)) = wire.anchor {
            if wire.outstanding.first().is_none_or(|next| *next > through) {
                wire.anchor = None;
            } else if first && wire.outstanding.first().is_some_and(|next| *next < through) {
                drop(wire);
                self.wire.runtime.wake_requests();
            }
        }
    }
}
