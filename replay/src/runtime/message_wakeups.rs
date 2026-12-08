//! Route streaming message wakes to the writers for the recorded connection.
use std::collections::{HashMap, VecDeque};

use smallvec::SmallVec;
use tokio::sync::watch;
use uuid::Uuid;

#[derive(Debug, Default)]
pub(super) struct MessageWakeups {
    connections: VecDeque<(u64, Uuid)>,
    watchers: HashMap<Uuid, watch::Sender<()>>,
}

impl MessageWakeups {
    pub(super) fn extend(&mut self, connections: Vec<(u64, Uuid)>) {
        self.connections.extend(connections);
    }

    pub(super) fn subscribe(&mut self, connection: Uuid) -> watch::Receiver<()> {
        if let Some(sender) = self.watchers.get(&connection) {
            return sender.subscribe();
        }
        self.watchers
            .retain(|_, sender| sender.receiver_count() != 0);
        let (sender, receiver) = watch::channel(());
        self.watchers.insert(connection, sender);
        receiver
    }

    pub(super) fn senders(&mut self, sequence: Option<u64>) -> SmallVec<[watch::Sender<()>; 1]> {
        if let Some(sequence) = sequence {
            while self
                .connections
                .front()
                .is_some_and(|(seq, _)| *seq < sequence)
            {
                self.connections.pop_front();
            }
            if let Some((seq, connection)) = self.connections.front()
                && *seq == sequence
            {
                return self.watchers.get(connection).cloned().into_iter().collect();
            }
        }
        // Unrouted messages and terminal changes remain visible on every writer.
        self.watchers.values().cloned().collect()
    }
}
