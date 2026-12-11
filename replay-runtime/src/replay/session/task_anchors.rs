//! Bind a live task using exact, recording-owned request identity evidence.

use std::collections::HashMap;

use anyhow::{Result, ensure};
use traffic_engine_replay::protocols::replay::http::task_anchor_request;
use traffic_model::observation::{RequestObservation, RequestScope};
use traffic_protocol::{connection::Endpoint, message::ProtocolMessage};
use traffic_recording_store::session::ownership::TaskAnchor;
use uuid::Uuid;

type Routes = HashMap<String, HashMap<String, Group>>;

#[derive(Debug, Default)]
pub(in crate::replay) struct TaskAnchors {
    endpoints: HashMap<String, HashMap<u16, Routes>>,
}

#[derive(Debug, Default)]
struct Group {
    fields: Vec<String>,
    owners: HashMap<(RequestScope, [u8; 32]), Uuid>,
}

impl TaskAnchors {
    pub(super) fn new(anchors: &[TaskAnchor]) -> Result<Self> {
        let mut result = Self::default();
        for anchor in anchors {
            let group = result
                .endpoints
                .entry(anchor.host.clone())
                .or_default()
                .entry(anchor.port)
                .or_default()
                .entry(anchor.method.clone())
                .or_default()
                .entry(anchor.uri.clone())
                .or_insert_with(|| Group {
                    fields: anchor.fields.clone(),
                    owners: HashMap::new(),
                });
            let key = (anchor.scope, anchor.fingerprint);
            ensure!(
                group.fields == anchor.fields,
                "Source task anchors at the same HTTP route use different identity fields"
            );
            ensure!(
                group
                    .owners
                    .get(&key)
                    .is_none_or(|&owner| owner == anchor.source_task_id),
                "Source task anchor {} has an ambiguous request identity",
                anchor.sequence
            );
            group.owners.insert(key, anchor.source_task_id);
        }
        Ok(result)
    }

    pub(in crate::replay) fn owner(
        &self,
        endpoint: &Endpoint,
        request: &dyn ProtocolMessage,
    ) -> Option<(RequestObservation, Uuid)> {
        let routes = self
            .endpoints
            .get(endpoint.host.as_str())?
            .get(&endpoint.port)?;
        let (method, uri, body) = task_anchor_request(request)?;
        let group = routes.get(method)?.get(uri)?;
        let target = *request.request_observation()?;
        let fingerprint = TaskAnchor::fingerprint(&group.fields, body).ok()?;
        let source = *group.owners.get(&(target.scope, fingerprint))?;
        Some((target, source))
    }
}
