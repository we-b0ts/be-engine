//! Read generated sample metadata without opening any protected payload.
use std::path::Path;

use anyhow::Result;
use serde::Serialize;
use traffic_e2e::{
    E2eEventSessionResult,
    e2e_run::event_session_inputs,
    session::{GeneratedSite, InputPage, InputSelection},
};
use uuid::Uuid;

use super::workflow;

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// Apply the ownership and site corrections frozen for this Replay.
    #[arg(long,requires_all=["recording_run_id","attempt"])]
    run_key: Option<String>,
    /// Inspect the exact attempt, independent of the currently active round.
    #[arg(long, requires = "run_key")]
    attempt: Option<Uuid>,
    /// Restrict to one primary request and its children.
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..))]
    case_request_seq: Option<u64>,
    /// Select the observed task or its named owner in the frozen plan.
    #[arg(long)]
    source_task_id: Option<Uuid>,
    /// Match the effective site name exactly.
    #[arg(long, allow_hyphen_values = true)]
    site: Option<String>,
    /// Match a Source observation number, independent of the Session timeline.
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..),conflicts_with="evidence_seq")]
    observation: Option<u64>,
    /// Match only supplements based on this Session evidence sequence.
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..),requires="attempt")]
    evidence_seq: Option<u64>,
    /// Maximum number of rows per page.
    #[arg(long,default_value_t=25,value_parser=clap::value_parser!(u16).range(1..=200))]
    limit: u16,
    /// Continue the same recording, attempt and selection.
    #[arg(long, requires = "recording_run_id")]
    cursor: Option<String>,
}

#[derive(Serialize)]
pub(super) struct Inputs {
    recording_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    run_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempt_id: Option<String>,
    #[serde(flatten)]
    page: InputPage,
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<Vec<String>>,
}

fn command(id: &str, attempt: Option<(&str, &str)>, selection: &InputSelection) -> Vec<String> {
    let mut cmd = vec!["inputs".to_owned(), "--recording-run-id".into(), id.into()];
    if let Some((key, id)) = attempt {
        cmd.extend([
            "--run-key".into(),
            key.into(),
            "--attempt".into(),
            id.into(),
        ]);
    }
    if let Some(seq) = selection.case_request_seq {
        cmd.extend(["--case-request-seq".into(), seq.to_string()]);
    }
    if let Some(task) = selection.source_task_id {
        cmd.extend(["--source-task-id".into(), task.to_string()]);
    }
    if let Some(site) = &selection.site {
        cmd.extend(["--site".into(), site.clone()]);
    }
    if let Some(n) = selection.observation {
        cmd.extend(["--observation".into(), n.to_string()]);
    }
    if let Some(seq) = selection.evidence_seq {
        cmd.extend(["--evidence-seq".into(), seq.to_string()]);
    }
    cmd
}

/// Show adjacent sites for the owner too. An absent or misspelled Target
/// site would otherwise direct the reader to an empty result.
pub(super) fn query(
    id: &str,
    attempt: &E2eEventSessionResult,
    focus: &GeneratedSite,
) -> Vec<String> {
    let selection = if let Some(seq) = focus.case_request_seq {
        InputSelection {
            case_request_seq: Some(seq),
            ..Default::default()
        }
    } else if let Some(task) = focus.source_task_id {
        InputSelection {
            source_task_id: Some(task),
            ..Default::default()
        }
    } else {
        InputSelection {
            site: Some(focus.site.clone()),
            ..Default::default()
        }
    };
    command(
        id,
        Some((&attempt.run_key, &attempt.attempt_id)),
        &selection,
    )
}

pub(super) fn read(root: &Path, id: Option<&str>, args: Args) -> Result<Inputs> {
    let recording = workflow::evidence_recording(root, id)?;
    let selection = InputSelection {
        case_request_seq: args.case_request_seq,
        source_task_id: args.source_task_id,
        site: args.site,
        observation: args.observation,
        evidence_seq: args.evidence_seq,
    };
    let mut page = event_session_inputs(
        root,
        &recording.root,
        args.run_key.as_deref().zip(args.attempt),
        &selection,
        args.cursor.as_deref(),
        args.limit,
    )?;
    let attempt_id = args.attempt.map(|id| id.simple().to_string());
    let next = page.next_cursor.take().map(|cursor| {
        let mut cmd = command(
            &recording.id,
            args.run_key.as_deref().zip(attempt_id.as_deref()),
            &selection,
        );
        cmd.extend([
            "--limit".into(),
            args.limit.to_string(),
            "--cursor".into(),
            cursor,
        ]);
        cmd
    });
    Ok(Inputs {
        recording_id: recording.id,
        run_key: args.run_key,
        attempt_id,
        page,
        next,
    })
}
