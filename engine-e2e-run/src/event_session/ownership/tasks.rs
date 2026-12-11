//! Resolve exact request identities from recorded task anchors.

use std::{collections::BTreeSet, path::Path};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use traffic_engine_replay::protocols::replay::http::{RecordedHttpExchange, decode_recorded_body};
use traffic_model::observation::{RequestObservation, RequestScope};
use traffic_recording_store::{session::ownership::TaskAnchor, session_records::query_dependency};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Anchors {
    source_request_seqs: Vec<u64>,
    json_fields: Vec<String>,
}

pub(super) fn resolve(recording: &Path, groups: Vec<Anchors>) -> Result<Vec<TaskAnchor>> {
    let mut anchors = Vec::new();
    let mut sequences = BTreeSet::new();
    for group in groups {
        ensure!(
            (1..=16).contains(&group.json_fields.len())
                && group
                    .json_fields
                    .iter()
                    .all(|field| field.starts_with('/') && field.len() <= 256),
            "task anchors require 1 to 16 JSON field pointers"
        );
        let mut fields = group.json_fields;
        fields.sort_unstable();
        ensure!(
            fields.windows(2).all(|pair| pair[0] != pair[1]),
            "duplicate task anchor field"
        );
        ensure!(
            !group.source_request_seqs.is_empty(),
            "empty task anchor group"
        );
        for sequence in group.source_request_seqs {
            ensure!(
                sequences.insert(sequence),
                "duplicate task anchor sequence {sequence}"
            );
            ensure!(sequences.len() <= 256, "task anchor limit exceeded");
            let anchor = resolve_http(recording, sequence, &fields)
                .with_context(|| format!("resolve Source task anchor {sequence}"))?;
            anchors.push(anchor);
        }
    }
    Ok(anchors)
}

fn resolve_http(recording: &Path, sequence: u64, fields: &[String]) -> Result<TaskAnchor> {
    let value = query_dependency(recording, sequence)?;
    ensure!(
        value["capture"]["sequence"].as_u64() == Some(sequence)
            && value["capture"]["semantic_required"] == true,
        "task anchor must be a required request admission"
    );
    ensure!(
        value["event_type"] == "http_exchange",
        "task anchor requires a recorded HTTP request"
    );
    let row: RecordedHttpExchange = serde_json::from_value(value)?;
    let observation = row
        .observation
        .filter(|meta| !meta.task_id.is_nil())
        .context("task anchor is missing its Source task ID")?;
    let (_, endpoint) = row.identity()?;
    let body = decode_recorded_body(&row.request_body)?;
    let uri: hyper::Uri = row.uri.parse()?;
    let method: hyper::Method = row.method.parse()?;
    Ok(TaskAnchor {
        sequence,
        scope: observation.scope,
        source_task_id: observation.task_id,
        host: endpoint.host,
        port: endpoint.port,
        method: method.as_str().to_owned(),
        uri: uri
            .path_and_query()
            .context("task anchor URI has no path")?
            .to_string(),
        fields: fields.to_vec(),
        fingerprint: TaskAnchor::fingerprint(fields, &body)?,
    })
}

pub(super) fn case_task(recording: &Path, case_id: Uuid, sequence: u64) -> Result<Uuid> {
    let value = query_dependency(recording, sequence)?;
    ensure!(
        value["capture"]["sequence"].as_u64() == Some(sequence),
        "invalid Case task anchor {sequence}"
    );
    let observation: RequestObservation = serde_json::from_value(value["observation"].clone())?;
    ensure!(
        observation.scope == (RequestScope::Case { case_id }) && !observation.task_id.is_nil(),
        "task anchor {sequence} is not owned by the corrected Case"
    );
    Ok(observation.task_id)
}
