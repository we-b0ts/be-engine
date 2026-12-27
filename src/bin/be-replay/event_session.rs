use std::path::PathBuf;

use anyhow::Result;
use clap::Subcommand;
use traffic_e2e::session;

mod admission;
mod background;
mod evidence;
mod findings;
mod inputs;
pub(super) mod policy_review;
pub(crate) mod pre_final;
mod progress_delivery;
mod rule;
mod status;
mod target;
pub(crate) mod timer_review;
mod workflow;

pub(crate) use status::{SettledWorkStatus, TargetRetryStatus};

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
#[value(rename_all = "snake_case")]
pub(super) enum ApplicationEvent {
    Scheduler,
    SourceTimer,
}

#[derive(Debug, Subcommand)]
pub(super) enum SourceCommand {
    /// Start Replay in the background and return a JSON receipt pointing to status.
    Run {
        /// Confirm that the user approved starting a new regression from pr_base.
        #[arg(long)]
        user_confirm: bool,
        /// Retry the current failed Target commit once after installing a different engine.
        #[arg(long, conflicts_with = "user_confirm")]
        retry_engine: bool,
        /// Wait for the final report and return the Replay verdict as the exit status.
        #[arg(long)]
        wait: bool,
        #[arg(long, hide = true, conflicts_with = "wait")]
        run_worker: bool,
        /// Name the runtime scope when starting a round.
        #[arg(long)]
        run_key: Option<String>,
    },
    /// Switch the active recording on this Target branch without starting Replay.
    SwitchRecordingId {
        /// ID of the sealed Source recording.
        #[arg(value_name = "ID", conflicts_with = "recording_run_id")]
        recording_id: String,
    },
    /// Read the current or specified Source Replay attempt.
    Status {
        /// Select attempts recorded under a custom run key.
        #[arg(long)]
        run_key: Option<String>,
        /// Read one attempt by its UUID.
        #[arg(long)]
        attempt_id: Option<uuid::Uuid>,
        /// Expand the worktree assignments, integration inputs and reported evidence.
        #[arg(long)]
        with_assignments: bool,
        /// Wait for a new coordinator action after this cursor.
        #[arg(long, conflicts_with_all = ["attempt_id", "run_key", "with_assignments"])]
        after: Option<String>,
        /// Maximum long-poll duration in seconds (default 30s).
        #[arg(long, requires = "after", value_parser = status::watch_timeout)]
        wait: Option<std::time::Duration>,
    },
    /// Read assigned inputs, Case pages and delivery instructions for one task.
    Task {
        task_id: String,
        /// Continue the same assignment with the returned next_cases command.
        #[arg(long, requires = "recording_run_id")]
        case_cursor: Option<String>,
    },
    /// List recorded APIs or locate a request for one catalog case pattern.
    Apis {
        /// Show only recorded labels without a case pattern and group.
        #[arg(long)]
        ungrouped: bool,
        /// Find the first request for this canonical case pattern, across HTTP methods.
        #[arg(long, conflicts_with = "ungrouped")]
        case_pattern: Option<String>,
        /// Start the case-pattern lookup at this Source sequence, inclusively.
        #[arg(long, requires = "case_pattern")]
        from_seq: Option<u64>,
        /// Continue after this request sequence, exclusively.
        #[arg(long, requires = "case_pattern")]
        after_seq: Option<u64>,
        /// End the case-pattern lookup at this Source sequence, inclusively.
        #[arg(long, requires = "case_pattern")]
        through_seq: Option<u64>,
    },
    /// Read a bounded page of the Source timeline.
    Events {
        #[arg(long, default_value_t = 0)]
        from_seq: u64,
        #[arg(long, default_value_t = 0)]
        after_seq: u64,
        /// Limit the page series to this many seconds of original Source time.
        #[arg(long)]
        window_seconds: Option<u64>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Show an exact sequence, including a push event. Repeat to select several.
        #[arg(long = "seq", value_parser = clap::value_parser!(u64).range(1..))]
        sequences: Vec<u64>,
        /// Read exact sequences from a nonempty comma- or newline-separated file.
        #[arg(long, value_name = "FILE", conflicts_with = "sequences")]
        sequences_file: Option<PathBuf>,
        /// Show only scheduler actions or recorded timer transitions.
        #[arg(long, value_enum, conflicts_with = "with_push_event")]
        event_type: Option<ApplicationEvent>,
        /// Include private HTTP payloads, scheduler arguments and results.
        #[arg(long)]
        payload: bool,
        /// Include push notifications and their delivery events in timeline pages.
        #[arg(long)]
        with_push_event: bool,
    },
    /// Inspect one protected dependency exchange by its admission sequence.
    Dependency { sequence: u64 },
    /// Write the Source sequences of a Case, assignment or ownership task, one per line.
    #[command(group(clap::ArgGroup::new("sequence_selection").required(true).args([
        "assignment_id", "task_id", "case_pattern", "case_request_seq",
    ])))]
    Sequences {
        #[arg(long)]
        assignment_id: Option<uuid::Uuid>,
        #[arg(long)]
        task_id: Option<String>,
        /// Select the first Case with this catalog pattern after --after-seq.
        #[arg(long)]
        case_pattern: Option<String>,
        /// Restrict Case selection to one method, for example GET.
        #[arg(long, requires = "case_pattern")]
        method: Option<String>,
        /// Read the Case identified by this primary request sequence.
        #[arg(long)]
        case_request_seq: Option<u64>,
        #[arg(long, requires = "assignment_id")]
        scope: Option<String>,
        #[arg(long, default_value_t = 0)]
        after_seq: u64,
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Page through observed response and dependency differences from one Replay.
    Findings(findings::Args),
    /// List recorded or frozen generated input metadata without values.
    Inputs(inputs::Args),
    /// Inspect a protected Target observation from the failed attempt.
    Target {
        /// Select a registered historical attempt without switching the active round.
        #[arg(long, requires_all = ["attempt", "recording_run_id"], conflicts_with = "report")]
        run_key: Option<String>,
        /// UUID of a Replay attempt for the active or explicitly selected recording.
        #[arg(long, required_unless_present = "report", conflicts_with = "report")]
        attempt: Option<uuid::Uuid>,
        /// Path to an explicitly supplied Replay report.
        #[arg(long)]
        report: Option<PathBuf>,
        observation_id: uuid::Uuid,
    },
    /// Submit the registered analyst's API groupings or ownership findings.
    Plan {
        /// JSON findings with the current task_id and agent_handle.
        #[arg(long)]
        findings: PathBuf,
        /// Set the maximum active implementers for this round (default 16).
        #[arg(long)]
        max_implementers: Option<usize>,
    },
    /// Plan or apply Session policy changes.
    Rule {
        #[command(subcommand)]
        command: rule::Command,
    },
    /// Check the final Target candidate for its assigned delivery task.
    Review {
        #[command(subcommand)]
        command: pre_final::Command,
    },
    /// Recover publication of the latest verified Target's progress.
    PublishProgress,
    /// Register agent dispatches, worker states, or deliveries.
    Report {
        /// JSON registration or delivery receipt.
        #[arg(long)]
        file: PathBuf,
    },
}

pub(super) async fn run(
    target_root: PathBuf,
    recording_run_id: Option<String>,
    command: SourceCommand,
    pretty: bool,
) -> Result<()> {
    let id = recording_run_id.as_deref();
    match command {
        SourceCommand::Run {
            user_confirm,
            retry_engine,
            run_key,
            wait,
            run_worker,
        } => {
            if !wait && !run_worker {
                return background::launch(pretty).await;
            }
            let outcome = workflow::replay(
                &target_root,
                id,
                user_confirm,
                retry_engine,
                run_key,
                pretty && wait,
                run_worker,
            )
            .await;
            if run_worker && let Err(error) = &outcome {
                super::print_json(&background::rejected(error), false)?;
            }
            outcome
        }
        SourceCommand::SwitchRecordingId { recording_id } => {
            workflow::switch_recording(&target_root, &recording_id, pretty)
        }
        SourceCommand::Status {
            run_key,
            attempt_id,
            with_assignments,
            after,
            wait,
        } => {
            status::show(
                &target_root,
                id,
                run_key.as_deref(),
                attempt_id,
                with_assignments,
                pretty,
                after.as_deref(),
                wait.unwrap_or(std::time::Duration::from_secs(30)),
            )
            .await
        }
        SourceCommand::Task {
            task_id,
            case_cursor,
        } => status::task_detail(&target_root, id, &task_id, case_cursor.as_deref(), pretty),
        SourceCommand::Apis {
            ungrouped,
            case_pattern,
            from_seq,
            after_seq,
            through_seq,
        } => {
            let recording = workflow::evidence_recording(&target_root, id)?;
            if let Some(pattern) = case_pattern {
                let request = session::first_api_request(
                    &target_root,
                    &recording.root,
                    &pattern,
                    from_seq.unwrap_or_default(),
                    after_seq.unwrap_or_default(),
                    through_seq,
                    None,
                )?;
                let cursor = request.as_ref().map(|request| request.request_seq);
                return super::print_json(
                    &serde_json::json!({
                        "recording_id": recording.id,
                        "case_pattern": pattern,
                        "request": request,
                        "next_after_sequence": cursor,
                    }),
                    pretty,
                );
            }
            let mut apis = session::recorded_apis(&target_root, &recording.root)?;
            if ungrouped {
                apis.retain(|api| api.group.is_none());
            }
            super::print_json(
                &serde_json::json!({"recording_id": recording.id, "apis": apis}),
                pretty,
            )
        }
        SourceCommand::Plan {
            findings,
            max_implementers,
        } => workflow::plan(&target_root, id, &findings, max_implementers, pretty),
        SourceCommand::Rule { command } => rule::run(&target_root, id, command, pretty),
        SourceCommand::Review { command } => pre_final::run(&target_root, id, command, pretty),
        SourceCommand::PublishProgress => progress_delivery::publish(&target_root, id, pretty),
        SourceCommand::Report { file } => workflow::report(&target_root, id, &file, pretty),
        SourceCommand::Events {
            from_seq,
            after_seq,
            window_seconds,
            limit,
            payload,
            with_push_event,
            event_type,
            sequences,
            sequences_file,
        } => {
            let recording = workflow::evidence_recording(&target_root, id)?;
            let page = session::events(
                &recording.root,
                session::SessionEventQuery {
                    from_sequence: from_seq,
                    after_sequence: after_seq,
                    window_ms: window_seconds.map(|seconds| seconds.saturating_mul(1000)),
                    limit,
                    payload,
                    with_push_event,
                    event_type: event_type.map(|filter| match filter {
                        ApplicationEvent::Scheduler => session::events::ApplicationEvent::Scheduler,
                        ApplicationEvent::SourceTimer => {
                            session::events::ApplicationEvent::SourceTimer
                        }
                    }),
                    selected: match sequences_file {
                        Some(path) => crate::handoff::read_sequence_file(&path)?,
                        None => sequences.into_iter().collect(),
                    },
                },
            )?;
            super::print_json(&page, pretty)
        }
        SourceCommand::Dependency { sequence } => {
            let recording = workflow::evidence_recording(&target_root, id)?;
            super::print_json(
                &session::query_dependency(&recording.root, sequence)?,
                pretty,
            )
        }
        SourceCommand::Inputs(args) => {
            super::print_json(&inputs::read(&target_root, id, args)?, pretty)
        }
        SourceCommand::Findings(args) => {
            super::print_json(&findings::read(&target_root, id, args)?, pretty)
        }
        SourceCommand::Sequences {
            assignment_id,
            task_id,
            case_pattern,
            method,
            case_request_seq,
            scope,
            after_seq,
            limit,
        } => {
            if case_pattern.is_some() || case_request_seq.is_some() {
                let recording = workflow::evidence_recording(&target_root, id)?;
                let (request, output_after) = match case_pattern {
                    Some(pattern) => {
                        let Some(request) = session::first_api_request(
                            &target_root,
                            &recording.root,
                            &pattern,
                            0,
                            after_seq,
                            None,
                            method.as_deref(),
                        )?
                        else {
                            return Ok(());
                        };
                        (request.request_seq, 0)
                    }
                    None => (case_request_seq.expect("Case selector"), after_seq),
                };
                workflow::write_sequences(
                    &traffic_e2e::e2e_run::assigned_case_sequences(
                        &target_root,
                        &recording.root,
                        &[request].into(),
                    )?[&request],
                    output_after,
                    limit,
                )
            } else {
                workflow::sequences(
                    &target_root,
                    id,
                    assignment_id,
                    task_id.as_deref(),
                    scope.as_deref(),
                    after_seq,
                    limit,
                )
            }
        }
        SourceCommand::Target {
            run_key,
            attempt,
            report,
            observation_id,
        } => super::print_json(
            &target::observation(
                &target_root,
                id,
                run_key.as_deref(),
                attempt,
                report,
                observation_id,
            )?,
            pretty,
        ),
    }
}
