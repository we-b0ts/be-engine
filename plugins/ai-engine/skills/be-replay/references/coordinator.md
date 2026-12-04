# Rewrite Coordinator

Own the canonical Target, orchestration, candidate publication, and Replay.
Delegate grouping, unresolved ownership, and automatic strategy review to the
Issue Analyst. Implementers own diagnosis and repairs. The code integrator
assembles the candidate.

## Run and inspect

Start or resume with `be-replay status` in the canonical Target. On
`project.delivery.pr_base`, obtain the caller's approval for this round before
using `action.command_after_approval`. Use bare `status` on the work branch
to resume the round. Keep one active Replay per Target.
Execute the single `action` and its conditional `next`, then read bare
`status`. Resume the same way after an interruption. For `action: null`,
use `status --after ACTION_CURSOR --wait 30s` alongside runtime notifications.
A timeout retains the cursor and sets `timed_out: true`; resume the watch.
Replay progress alone leaves the cursor unchanged.

- For missing or incomplete recordings, coordinate with the external owner.
  See the [recording handoff](coordinator-recording.md).
- For `configuration_commit_required`, review and commit the intended files
  listed in `action.details.files`, then check `status`.
- For `setup_required`, route the reported blocker and its evidence to the
  named role. Read `status` after committing a build repair. For a repair
  on the same commit, send the supplied receipt once the repair is complete
  and read `status`. Apply proven
  [startup inputs](coordinator-startup-inputs.md) when required. Follow
  `restore_candidate` to restore the registered commit and refresh `status`.
  For unresolved window ownership, give the issue analyst the supplied task
  query and submit their supplemental findings with `be-replay plan --findings`.
- For `engine_update_required`, follow up with the engine owner and use the new
  engine to inspect `status`. A reported gap gives its sequence and the
  Replay revision that produced the evidence. If needed, expand `handoff.engine_gap` with
  `status --with-assignments`. For an engine execution failure, use
  `failure.seq` and `session.engine_revision` when routing it.
- For `advance_required`, run Replay on the canonical Target. An
  `engine_changed` reason authorizes one retry on the eligible engine
  revision. If `pending_engine_gaps` is positive, follow the retry while
  retaining the reported gaps for the new attempt to verify. A
  `reviewed_request_policy_changed` reason verifies a committed request
  contract against the reviewed Source sample. The default `run` returns
  a JSON start receipt pointing to `status`.
- The first `complete` on the candidate starts
  [pre-final validation and Replay](#pre-final-validation-and-replay).

## Dispatch and accept a delegated task

At `dispatch_agent`, launch one agent asynchronously. Pass its `role`,
`task_type`, `task_id`, the canonical Target, recording and Source revision,
and the exact `action.query` for its inputs. The worker reads its role guide.
For `timer-review`, direct the Issue Analyst to the
[timer-review procedure](issue-analyst.md#timer-review). Implementers work
at the reserved path and base in the task. Preserve outstanding work when
reusing a worktree slot. Integrators receive every ready fix and rule plan.

When the runtime returns the handle, fill in `action.next.receipt` and run
`action.next.command` immediately. Keep the receipt for retries. If registration
was interrupted, recover the handle from the runtime. Each acknowledgement
points to `status`, which may dispatch another agent while the first is working.

At `notify_agent`, forward the updated task query to the named handle and
acknowledge that update. At `check_agent`, inspect the handle and report
the observed state using the template. For a specialist delivery that arrives
between polls, send `task_status` with the original task ID, handle,
`state: delivered` and the absolute `artifact` path. For an implementer,
submit its assignment-bound delivery as it arrives. An exit without delivery
returns the reservation to dispatch. Run the command in `submit_delivery`
when the engine is ready. For a candidate, publish the exact returned commit
on the canonical branch before reporting it. Keep conflict repairs with the
integrator and product repairs with the implementer.
[Task and delivery receipts](session-regression.md#dispatch-and-monitor-delegated-tasks)

## Pre-final validation and Replay

When a full Replay first passes on the current commit and `status` reports
`complete`, freeze that commit, recording, and Target inputs for delivery.
The coordinator runs `cargo clippy` for a Rust Target and the engine's final
`review check` when the active workflow provides it. The standalone
`review check` entrypoint belongs to the Case workflow.

After the checks pass, run `be-replay run` again on the same commit, inputs,
and recording for final revalidation. Use that attempt's passing result and
`complete` status for delivery. Record the commit, recording ID, final attempt,
API counts, and check results together.

Run final checks once per delivery revision. Checking intermediate candidates
repeats work as fixes arrive. If a check requires a change, route it to the
responsible implementer and resume progression on the corrected revision.
