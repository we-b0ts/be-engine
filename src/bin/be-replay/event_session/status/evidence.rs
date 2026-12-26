//! Keep evidence commands bound to the recording and registered attempt that
//! produced the failure, even if a coordinator later switches recordings.
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use traffic_e2e::E2eEventSessionResult;
use uuid::Uuid;

use crate::handoff::AssignmentDetail;

use super::{expected_failure_event, is_engine_failure, mismatch};

const SUMMARY_ARRIVALS: usize = 2;
type Command = Vec<String>;

#[derive(Serialize)]
struct Queries {
    #[serde(skip_serializing_if = "Option::is_none")]
    inputs: Option<Command>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    other_inputs: Vec<Command>,
    #[serde(skip_serializing_if = "Option::is_none")]
    event: Option<Command>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dependency: Option<Command>,
    #[serde(skip_serializing_if = "Option::is_none")]
    later: Option<Command>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<Command>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    other_targets: Vec<Command>,
}

/// Status, task handoffs and foreground results use the same selected attempt.
pub(in crate::event_session) fn attach_evidence<'a>(
    view: &mut Value,
    recording_id: &str,
    attempt: &'a E2eEventSessionResult,
    detail: AssignmentDetail,
) -> Option<Failure<'a>> {
    super::super::findings::attach(view, recording_id, attempt);
    let mut failure = failure_view(attempt);
    if let Some(failure) = &mut failure {
        view["failure"] = failure.render(recording_id, attempt, detail);
    }
    for (key, summary) in [
        ("response_repairs", &attempt.events.deferred_findings),
        (
            "http_header_repairs",
            &attempt.events.deferred_http_header_findings,
        ),
    ] {
        if let Some(summary) = summary {
            view[key] = json!(summary);
        }
    }
    failure
}

impl Failure<'_> {
    pub(super) fn attach_assignment_inputs(
        &self,
        task: &mut Value,
        recording: &str,
        attempt: &E2eEventSessionResult,
        workflow: &crate::handoff::Workflow,
    ) -> anyhow::Result<()> {
        let Some(generated) = &self.generated_context else {
            return Ok(());
        };
        let Some(id) = task.get("assignment_id").and_then(Value::as_str) else {
            return Ok(());
        };
        if workflow
            .active_failure_attempt()
            .is_none_or(|id| id.simple().to_string() != attempt.attempt_id)
        {
            return Ok(());
        }
        let assigned = workflow.assignment_sequences(id.parse()?, None)?;
        let sites = generated.affected_sites().filter(|site| {
            if let Some(seq) = site.case_request_seq {
                assigned.contains(&seq)
            } else {
                // An exit event can be assigned to one named process owner.
                site.source_task_id == generated.focus.source_task_id
                    && generated.focus.case_request_seq.is_none()
                    && self.seq.is_some_and(|seq| assigned.contains(&seq))
            }
        });
        if let Some(query) = super::super::inputs::queries(recording, attempt, sites)
            .into_iter()
            .next()
        {
            task["guide"]["inputs"] = json!(query);
        }
        Ok(())
    }

    fn render(
        &mut self,
        id: &str,
        attempt: &E2eEventSessionResult,
        detail: AssignmentDetail,
    ) -> Value {
        let context = self
            .request_context
            .take()
            .map(|context| visible_context(context, detail));
        if detail == AssignmentDetail::Summary {
            self.optimistic_timer_wakes = None;
            self.planned_timer_wakes = None;
        }
        let source = |args: &[&str], number: u64| {
            args.iter()
                .map(|arg| (*arg).to_owned())
                .chain([number.to_string(), "--recording-run-id".into(), id.into()])
                .collect::<Command>()
        };
        let event = |seq| source(&["events", "--seq"], seq);
        let mut seen = BTreeSet::new();
        let mut target = |observation: &str| {
            let uuid = Uuid::parse_str(observation).ok()?;
            seen.insert(uuid)
                .then(|| super::super::target::query(id, attempt, observation))
        };
        let recent = context
            .as_ref()
            .and_then(|c| c.get("generated_inputs")?.as_array()?.first())
            .and_then(|site| traffic_e2e::session::GeneratedSite::deserialize(site).ok());
        let mut inputs = if let Some(generated) = &self.generated_context {
            super::super::inputs::queries(id, attempt, generated.affected_sites())
        } else {
            super::super::inputs::queries(id, attempt, recent.iter())
        }
        .into_iter();
        let queries = Queries {
            inputs: inputs.next(),
            other_inputs: inputs.collect(),
            event: self.seq.filter(|seq| *seq > 0).map(event),
            dependency: self
                .expected
                .as_ref()
                .and_then(|e| e.dependency_sequence)
                .map(|n| source(&["dependency"], n)),
            later: self.later_source_seq.filter(|seq| *seq > 0).map(event),
            target: self.target_observation_id.and_then(&mut target),
            other_targets: context
                .as_ref()
                .and_then(|c| c["arrivals"].as_array())
                .into_iter()
                .flatten()
                .filter_map(|row| row["target_observation_id"].as_str())
                .filter_map(target)
                .collect(),
        };
        let mut output = json!(self);
        if let Some(context) = context {
            output["request_context"] = context;
        }
        let queries = json!(queries);
        if queries.as_object().is_some_and(|q| !q.is_empty()) {
            output["queries"] = queries;
        }
        output
    }
}

// Do not serialize discarded arrivals or expose commands for hidden rows.
fn visible_context(context: &Value, detail: AssignmentDetail) -> Value {
    if detail == AssignmentDetail::Summary
        && let Some(fields) = context.as_object()
        && let Some(rows) = fields.get("arrivals").and_then(Value::as_array)
        && rows.len() > SUMMARY_ARRIVALS
    {
        return Value::Object(
            fields
                .iter()
                .map(|(key, value)| {
                    let field = if key == "arrivals" {
                        Value::Array(rows[..SUMMARY_ARRIVALS].to_vec())
                    } else {
                        value.clone()
                    };
                    (key.clone(), field)
                })
                .collect(),
        );
    }
    context.clone()
}
#[derive(Serialize)]
pub(in crate::event_session) struct Failure<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seq_role: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) expected: Option<Expected<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_context: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_context: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    generated_context: Option<traffic_e2e::session::GeneratedFailure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_observation_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observation_role: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    later_source_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    optimistic_timer_wakes: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    planned_timer_wakes: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<&'static str>,
}

#[derive(Clone, Copy, Serialize)]
pub(super) struct Expected<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dependency_sequence: Option<u64>,
}

pub(super) fn failure_view(attempt: &E2eEventSessionResult) -> Option<Failure<'_>> {
    let failure = attempt.events.failure.as_ref();
    if failure.is_none() && attempt.error.is_none() {
        return None;
    }
    let engine_failure = is_engine_failure(attempt);
    let expected = if engine_failure {
        failure.and_then(|failure| expected_failure_event(attempt, failure))
    } else {
        mismatch(attempt)
    };
    let seq = expected
        .map(|(_, seq)| seq)
        .or_else(|| failure?["reported_sequence"].as_u64());
    // A completed timeline has no blocked event. Route the first recorded
    // repair without inventing a missing request or masking a runtime failure.
    let repair = (failure.is_none() && attempt.events.complete)
        .then(|| attempt.events.first_deferred_sequence())
        .flatten();
    let expected = expected.and_then(|(event, _)| {
        let kind = event["kind"].as_str();
        let dependency_sequence = event["dependency_sequence"].as_u64().filter(|seq| *seq > 0);
        (kind.is_some() || dependency_sequence.is_some()).then_some(Expected {
            kind,
            dependency_sequence,
        })
    });
    Some(Failure {
        seq: seq.or(repair),
        seq_role: repair.map(|_| "first_finding"),
        expected,
        request_context: failure.and_then(|f| f.get("request_context")),
        response_context: failure.and_then(|f| f.get("response_context")),
        generated_context: traffic_e2e::session::generated_failure(failure),
        optimistic_timer_wakes: failure.and_then(|failure| failure.get("optimistic_timer_wakes")),
        planned_timer_wakes: failure.and_then(|failure| failure.get("planned_timer_wakes")),
        reason: failure
            .and_then(|failure| failure["reason"].as_str())
            .or(attempt.error.as_deref()),
        target_observation_id: failure
            .and_then(|failure| failure["target_observation_id"].as_str()),
        observation_role: failure.and_then(|failure| failure["observation_role"].as_str()),
        later_source_seq: failure.and_then(|failure| failure["later_source_seq"].as_u64()),
        origin: engine_failure.then_some("engine"),
    })
}
