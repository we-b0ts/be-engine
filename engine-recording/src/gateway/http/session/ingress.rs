//! Order shutdown cancellation records before closing the ingress transports.

use std::{
    collections::{BTreeSet, HashSet},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::{Result, ensure};
use tokio::sync::watch;
use traffic_model::session::{ENGINE_SHUTDOWN_CANCEL_REASON, SessionEvent};
use uuid::Uuid;

use crate::AppState;

#[derive(Clone, Copy, Default)]
struct Connections {
    disconnected: bool,
    count: usize,
}

#[derive(Default)]
pub(crate) struct Ingress {
    exchanges: Mutex<Exchanges>,
    connections: watch::Sender<Connections>,
    admission_closed: AtomicBool,
}

#[derive(Default)]
struct Exchanges {
    active: BTreeSet<Uuid>,
    admitted: HashSet<Uuid>,
}

impl Ingress {
    pub(crate) fn accepting(&self) -> bool {
        !self.admission_closed.load(Ordering::Acquire) && !self.disconnected()
    }

    pub(crate) fn close_admission(&self) {
        self.admission_closed.store(true, Ordering::Release);
    }

    /// A spawned task can keep its Case context after the HTTP response ends.
    pub(crate) fn has_admitted_case(&self, case_id: Uuid) -> bool {
        self.exchanges
            .lock()
            .expect("session exchanges poisoned")
            .admitted
            .contains(&case_id)
    }

    pub(crate) fn connect(&self) -> Option<Connection> {
        self.connections
            .send_if_modified(|connections| {
                if connections.disconnected {
                    return false;
                }
                connections.count += 1;
                true
            })
            .then(|| Connection(self.connections.clone()))
    }

    pub(crate) fn disconnected(&self) -> bool {
        self.connections.borrow().disconnected
    }

    pub(crate) async fn wait_for_disconnect(&self) {
        let _ = self
            .connections
            .subscribe()
            .wait_for(|connections| connections.disconnected)
            .await;
    }

    pub(super) fn admit(&self, state: &AppState, request: serde_json::Value) -> Result<Uuid> {
        let mut exchanges = self.exchanges.lock().expect("session exchanges poisoned");
        ensure!(
            self.accepting(),
            "session recording is no longer accepting requests"
        );
        let exchange = state
            .recorder()
            .capture
            .session_primary_request(request)
            .inspect_err(|error| state.fail_session_recording(error))?;
        exchanges.active.insert(exchange);
        exchanges.admitted.insert(exchange);
        Ok(exchange)
    }

    pub(super) fn record(&self, state: &AppState, event: SessionEvent) -> Result<()> {
        let mut exchanges = self.exchanges.lock().expect("session exchanges poisoned");
        ensure!(!self.disconnected(), "recording ingress closed at shutdown");
        let ended = match &event {
            SessionEvent::PrimaryCancel { exchange, .. }
            | SessionEvent::PrimaryResponseEnd { exchange } => Some(*exchange),
            _ => None,
        };
        state.session_event(event)?;
        if let Some(exchange) = ended {
            exchanges.active.remove(&exchange);
        }
        Ok(())
    }

    pub(crate) async fn disconnect(&self, state: &AppState) -> Result<()> {
        let result = {
            let mut exchanges = self.exchanges.lock().expect("session exchanges poisoned");
            let result = std::mem::take(&mut exchanges.active)
                .into_iter()
                .try_for_each(|exchange| {
                    state.session_event(SessionEvent::PrimaryCancel {
                        exchange,
                        reason: ENGINE_SHUTDOWN_CANCEL_REASON.to_owned(),
                    })
                });
            // Publish every cancellation before any connection can observe shutdown.
            self.connections
                .send_modify(|connections| connections.disconnected = true);
            result
        };
        let _ = self
            .connections
            .subscribe()
            .wait_for(|connections| connections.count == 0)
            .await;
        result
    }
}

pub(crate) struct Connection(watch::Sender<Connections>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.send_modify(|connections| connections.count -= 1);
    }
}
