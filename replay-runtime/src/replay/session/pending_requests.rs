//! Retained Target observations still waiting for a Source request slot.
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use traffic_protocol::{ProtocolId, connection::Endpoint};
use uuid::Uuid;

type Entries = Arc<Mutex<BTreeMap<(usize, Uuid), (ProtocolId, Endpoint)>>>;

#[derive(Debug, Default)]
pub(in crate::replay) struct PendingRequests {
    entries: Entries,
}

impl PendingRequests {
    pub(in crate::replay) fn track(
        &self,
        index: usize,
        id: Uuid,
        protocol: ProtocolId,
        endpoint: &Endpoint,
    ) -> PendingObservation {
        let key = (index, id);
        self.entries
            .lock()
            .expect("pending request observations")
            .insert(key, (protocol, endpoint.clone()));
        PendingObservation {
            entries: Arc::clone(&self.entries),
            key,
        }
    }

    pub(in crate::replay) fn first_for(
        &self,
        protocol: ProtocolId,
        endpoint: &Endpoint,
    ) -> Option<Uuid> {
        self.entries
            .lock()
            .expect("pending request observations")
            .iter()
            .find(|(_, (seen_protocol, seen_endpoint))| {
                *seen_protocol == protocol && seen_endpoint == endpoint
            })
            .map(|((_, id), _)| *id)
    }
}

#[derive(Debug)]
pub(in crate::replay) struct PendingObservation {
    entries: Entries,
    key: (usize, Uuid),
}

impl Drop for PendingObservation {
    fn drop(&mut self) {
        self.entries
            .lock()
            .expect("pending request observations")
            .remove(&self.key);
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
        let _sql = pending.track(0, Uuid::new_v4(), sql, &first);
        let _port = pending.track(1, Uuid::new_v4(), cache, &other_port);
        let _host = pending.track(2, Uuid::new_v4(), cache, &other_host);
        assert_eq!(pending.first_for(cache, &first), None);

        let early = Uuid::new_v4();
        let later = Uuid::new_v4();
        let later_guard = pending.track(4, later, cache, &first);
        let early_guard = pending.track(3, early, cache, &first);
        assert_eq!(pending.first_for(cache, &first), Some(early));
        drop(early_guard);
        assert_eq!(pending.first_for(cache, &first), Some(later));
        drop(later_guard);
        assert_eq!(pending.first_for(cache, &first), None);
    }
}
