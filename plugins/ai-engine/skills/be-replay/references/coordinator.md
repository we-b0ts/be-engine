# Rewrite Coordinator

Check the [engine notification route](engine-notification.md) before launch.
Ask the user if none is established.

Own the canonical Target, orchestration, candidate publication, and Replay.
Route known API Cases and named process tasks directly to their implementers.
Delegate new route grouping, unresolved ownership, and automatic strategy
review to the Issue Analyst. Implementers own diagnosis and repairs. The code integrator
assembles the candidate.

## Run and inspect

Start or resume with `be-replay status` in the canonical Target. On
`project.delivery.pr_base`, obtain the caller's approval for this round before
using `action.command_after_approval`. Use bare `status` on the work branch
to resume the round. Keep one active Replay per Target.
Execute the single `action` and its conditional `next`, then read bare
`status`. Resume the same way after an interruption. When `action` is null,
follow `watch.command` alongside runtime notifications. A timeout retains the
cursor and sets `timed_out: true`. Replay progress alone leaves the cursor
unchanged. If there is no watch, inspect any warning or historical selection
before returning to bare `status`.

Use each command or query as an argument array for `be-replay` in the
canonical Target. Keep the array intact, including recording and attempt
selectors and paths with spaces. A worker in another worktree can pass
`--target-root /absolute/target`.

- Before the first attempt, `case_review.phase: initial` covers one full Case
  per method and pattern. Dispatch all ready groups. Registration reserves a
  worker. Only accepted deliveries and integration clear the gate.
- During Replay, monitor progress and accumulated differences. On stop,
  `case_review.phase: findings` covers specific failed and deferred work.
  Start with `case_review.owner` and `failure.queries`. Read
  [the retained findings](session-regression.md#read-failed-assertions)
  to identify shared causes and parallel work for other owners. The engine
  resolves known owners directly from Source and frozen corrections.
  [Source and Target ownership](source-target-integration.md)
- Use `task TASK_ID` for one handoff. For each ready delivery, check the
  assignment, sequence file, commit and focused checks. Submit the receipt
  and refresh status. Keep dispatching until no ready action remains.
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
  For unresolved event ownership, give the issue analyst the supplied task
  query and submit their supplemental findings with `be-replay plan --findings`.
- As soon as an engine gap is established, [notify the maintainer](engine-notification.md#report-a-capability-gap)
  separately from receipt submission. [Finish independent work, then wait](engine-notification.md#finish-independent-work-then-wait).
- For `engine_update_required`, follow up with the engine owner and use the new
  engine to inspect `status`. A reported gap gives its sequence and the
  Replay revision that produced the evidence. If needed, expand `handoff.engine_gap` with
  `status --with-assignments`. For an engine execution failure, use
  `failure.seq` and `session.engine_revision` when routing it.
- For `advance_required`, run Replay on the canonical Target. An
  `engine_changed` reason authorizes one retry on the eligible engine
  revision. This retry can proceed with pending Case deliveries. Keep those
  assignments active and continue collecting their receipts. Normal Replay
  waits for all assigned work to deliver. If `pending_engine_gaps` is positive,
  retain the reported gaps for the new attempt to verify. A
  `reviewed_request_policy_changed` reason verifies a committed request
  contract against the reviewed Source sample. The default `run` returns
  a JSON start receipt pointing to `status`.
- Follow `publish_progress_required` to recover progress publication. For
  `progress_commit_required`, commit the listed generated file and read `status`.
- At `complete`, report the checked candidate and Replay verdict.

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
was interrupted, recover the handle from the runtime by task ID before
launching anything else for that task. After a lost acknowledgement, retry
the same receipt with the original cursor. On a stale cursor, read `status`
and reconcile the task and handle. Each acknowledgement
points to `status`, which may dispatch another agent while the first is working.
Continue registering ready dispatches while active implementers work.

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

After Replay and required API work pass, the engine dispatches `pre-final`
to the code integrator. Register the handle and submit the returned receipt
through the usual task actions. [Integrator checks](code-integrator.md#pre-final)

When the integrator delivers an updated candidate, follow `advance_required`
to replay it. For the same failed sequence, a committed Target code change or
changed recording-local plan also gives one `advance_required`. Commit code
on the canonical Target or publish the [recording plan](target-timers.md),
then refresh `status`. Finish pending deliveries before an ordinary retry. A checked candidate that already passed goes to progress
publication and commit. Record the delivery commit, recording ID, passing
attempt, API counts and check results at `complete`.
