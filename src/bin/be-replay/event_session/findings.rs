//! Read-only, attempt-bound drill-down from status and implementer tasks.
use std::{collections::BTreeSet, path::Path};

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};
use traffic_e2e::{
    E2eEventSessionResult, E2eEventSessionState, policy_evidence, status_e2e_event_session,
};
use traffic_session_findings::{Finding, Page, Row};
use uuid::Uuid;

use super::{admission::CurrentAttempt, target, workflow};
use crate::round::Repository;

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// Inspect a registered Replay without switching the active recording.
    #[arg(long, requires_all = ["recording_run_id", "attempt"])]
    run_key: Option<String>,
    /// Match a registered attempt. Omit to use the current handoff.
    #[arg(long)]
    attempt: Option<Uuid>,
    /// Restrict results to an active implementer's assignment.
    #[arg(long, conflicts_with = "seq")]
    assignment_id: Option<Uuid>,
    /// Show findings at these exact Source positions. Repeat as needed.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    seq: Vec<u64>,
    /// Continue the same recording, attempt, assignment and sequence selection.
    #[arg(long, requires_all = ["run_key", "attempt"])]
    cursor: Option<String>,
    /// Maximum records to return per page.
    #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u16).range(1..=200))]
    limit: u16,
}

#[derive(Serialize)]
struct Counts {
    count: usize,
    retained: usize,
    omitted: usize,
    limited_responses: usize,
}

type Command = Vec<String>;

#[derive(Serialize)]
pub(super) struct Findings {
    recording_id: String,
    run_key: String,
    attempt_id: String,
    state: E2eEventSessionState,
    #[serde(skip_serializing_if = "Option::is_none")]
    assignment_id: Option<String>,
    attempt_findings: Counts,
    rows: Vec<Row>,
    queries: Queries,
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<Command>,
}

#[derive(Serialize)]
struct Queries {
    #[serde(skip_serializing_if = "Option::is_none")]
    events: Option<Command>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    targets: Vec<Command>,
}

fn counts(attempt: &E2eEventSessionResult) -> Counts {
    let events = &attempt.events;
    let count = events.deferred_finding_count();
    let retained = events.deferred_repairs().map(|s| s.retained).sum();
    Counts {
        count,
        retained,
        omitted: count.saturating_sub(retained),
        limited_responses: events.deferred_repairs().map(|s| s.limited_responses).sum(),
    }
}

fn query(
    recording: &str,
    attempt: &E2eEventSessionResult,
    assignment: Option<Uuid>,
) -> Vec<String> {
    let mut command = vec![
        "findings".to_owned(),
        "--recording-run-id".into(),
        recording.into(),
        "--run-key".into(),
        attempt.run_key.clone(),
        "--attempt".into(),
        attempt.attempt_id.clone(),
    ];
    if let Some(id) = assignment {
        command.extend(["--assignment-id".into(), id.simple().to_string()]);
    }
    command
}

pub(super) fn attach(view: &mut Value, recording: &str, attempt: &E2eEventSessionResult) {
    if attempt.events.first_deferred_sequence().is_none() {
        return;
    }
    let mut summary = json!(counts(attempt));
    summary["query"] = json!(query(recording, attempt, None));
    view["findings"] = summary;
}

pub(super) fn attach_assignment(
    task: &mut Value,
    recording: &str,
    attempt: &E2eEventSessionResult,
    active: Option<Uuid>,
) {
    if attempt.events.first_deferred_sequence().is_some()
        && active.is_some_and(|id| id.simple().to_string() == attempt.attempt_id)
        && let Some(id) = task["assignment_id"]
            .as_str()
            .and_then(|id| id.parse().ok())
    {
        task["guide"]["findings"] = json!(query(recording, attempt, Some(id)));
    }
}

fn positions(cursor: Option<&str>, scope: &str) -> Result<[u64; 2]> {
    let Some(cursor) = cursor else {
        return Ok([0; 2]);
    };
    let mut fields = cursor.split('.');
    let (Some(id), Some(response), Some(dependency), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        anyhow::bail!("invalid findings cursor; repeat the original query")
    };
    ensure!(
        id == scope,
        "findings cursor does not match this recording, Replay attempt or selection; restart the query"
    );
    let parse = |position: &str| {
        position
            .parse()
            .context("invalid findings cursor; repeat the original query")
    };
    Ok([parse(response)?, parse(dependency)?])
}

impl Args {
    fn next(
        &self,
        id: &str,
        attempt: &E2eEventSessionResult,
        scope: &str,
        [response, dependency]: [u64; 2],
    ) -> Vec<String> {
        let mut command = query(id, attempt, self.assignment_id);
        for seq in &self.seq {
            command.extend(["--seq".into(), seq.to_string()]);
        }
        command.extend([
            "--limit".into(),
            self.limit.to_string(),
            "--cursor".into(),
            format!("{scope}.{response}.{dependency}"),
        ]);
        command
    }
}

pub(super) fn read(root: &Path, id: Option<&str>, args: Args) -> Result<Findings> {
    let repo = Repository::load(root)?;
    // Pinned historical reads are independent of the current worktree branch.
    let round = (args.run_key.is_none() || args.assignment_id.is_some())
        .then(|| workflow::require_round(&repo))
        .transpose()?;
    let (recording, key) = if let Some(round) = &round {
        let recording = workflow::round_recording(&repo, round, id)?;
        ensure!(
            args.run_key
                .as_ref()
                .is_none_or(|key| *key == round.run_key),
            "assignment belongs to a different run; refresh task"
        );
        (recording, Some(round.run_key.as_str()))
    } else {
        (
            workflow::evidence_recording(&repo.root, id)?,
            args.run_key.as_deref(),
        )
    };
    let status = if let (None, Some(round)) = (args.attempt, &round) {
        CurrentAttempt::load(&repo, round, &recording)?.into_handoff()
    } else {
        status_e2e_event_session(&repo.root, &recording.root, key, args.attempt)?
    };
    let registered = status
        .attempt
        .context("no registered Replay to inspect; read status")?;
    let attempt = &registered;
    let selected = if let Some(assignment) = args.assignment_id {
        let workflow = &round.as_ref().context("no active assignment")?.workflow;
        ensure!(
            workflow.active_failure_attempt() == Some(attempt.attempt_id.parse()?),
            "assignment findings have changed; refresh task"
        );
        Some(workflow.assigned_findings(assignment, None)?.0)
    } else if args.seq.is_empty() {
        None
    } else {
        Some(args.seq.iter().copied().collect::<BTreeSet<_>>())
    };
    for summary in attempt.events.deferred_repairs() {
        summary.require_attempt(&attempt.progress)?;
    }
    // Offsets skip rows rejected by the previous filter. Reusing them for
    // another task or sequence set could turn an observed failure into an
    // empty page. Exclude page size and the live streams' growing byte counts.
    let scope = policy_evidence::digest(&serde_json::to_vec(&(
        "findings/v1",
        &recording.id,
        &attempt.run_key,
        &attempt.attempt_id,
        args.assignment_id,
        &selected,
    ))?);
    let page = Page::read(
        attempt.events.deferred_findings.as_ref(),
        attempt.events.deferred_http_header_findings.as_ref(),
        positions(args.cursor.as_deref(), &scope)?,
        args.limit.into(),
        |sequence| selected.as_ref().is_none_or(|seq| seq.contains(&sequence)),
    )?;
    let queries = evidence_queries(&recording.id, attempt, &page.rows);
    let next = page
        .next
        .map(|cursor| args.next(&recording.id, attempt, &scope, cursor));
    Ok(Findings {
        recording_id: recording.id,
        assignment_id: args.assignment_id.map(|id| id.simple().to_string()),
        state: status.state,
        attempt_findings: counts(attempt),
        run_key: registered.run_key,
        attempt_id: registered.attempt_id,
        rows: page.rows,
        queries,
        next,
    })
}

fn evidence_queries(recording: &str, attempt: &E2eEventSessionResult, rows: &[Row]) -> Queries {
    let events = (!rows.is_empty()).then(|| {
        let mut events = vec![
            "events".to_owned(),
            "--recording-run-id".into(),
            recording.to_owned(),
        ];
        let sequences: BTreeSet<_> = rows.iter().map(|row| row.sequence).collect();
        if sequences.len() > 50 {
            events.extend(["--limit".into(), sequences.len().to_string()]);
        }
        for seq in sequences {
            events.extend(["--seq".into(), seq.to_string()]);
        }
        events
    });
    let targets: BTreeSet<_> = rows
        .iter()
        .filter_map(|row| match &row.finding {
            Finding::DependencyHeader {
                target_observation_id,
                ..
            } => *target_observation_id,
            _ => None,
        })
        .collect();
    Queries {
        events,
        targets: targets
            .into_iter()
            .map(|observation| target::query(recording, attempt, &observation.to_string()))
            .collect(),
    }
}
