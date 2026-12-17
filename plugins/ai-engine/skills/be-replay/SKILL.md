---
name: be-replay
description: "Coordinate and verify backend rewrites against sealed Source traffic. Use for cross-language ports, API migrations, and compatibility replacements that need managed Replay and delegated analysis, implementation, and integration."
---

# Backend Replay

Use `be-replay` to verify a Target against a sealed Source recording.
The recording owner supplies the sealed directory under
`.traffic-e2e/local/artifacts/recordings/<run-id>/`. [Recording handoff](references/coordinator-recording.md)

If the recorder exits early, [diagnose capture before Replay](references/coordinator-recording.md#recorder-exited-early).

Before recording, trace observable values and branch decisions back to their
inputs. Use [generated inputs](references/generated-inputs.md) for local IDs,
randomness and business clock reads. Declare ID format and timestamp unit at
Source. Target validates a local ID candidate through the SDK and uses the
recorded input for all derived values. Wrap the native expression once at
its call site, e.g. `brz_replay::now!("jobs.due.now", Utc::now()).await?`.
Keep formatting and business helpers free of Replay. Removing the wrapper
must leave the native operation intact. Check the same guide at a failed seq.

Estimate missing events across the recording before backfilling a failed seq.
A small fixed set (roughly ten) can use [local corrections](references/generated-inputs.md#recover-an-omitted-case-input-in-a-sealed-recording).
If corrections grow with requests, fix Source and use the old recording to
check one complete Case per API. Reserve full Replay for a fresh recording.
Report sample coverage separately from a full PASS.

When an in-process cache can change which dependencies a request reaches or
what it returns, evaluate Source instrumentation before recording and plan the
Target cache integration. [Source recording](references/coordinator-recording.md#local-cache)
· [Target cache use](references/api-implementer-runtime-diagnosis.md#local-cache-and-runtime-state)

Choose [task ownership](references/source-target-integration.md#choose-task-ownership)
before adding workers or diagnosing concurrent dependencies.
For queued work, check recorded job kinds before the first run. Follow the
[scheduler guide](references/scheduler.md) for submission, delivery and handler binding.

## Start or resume as coordinator

For an explicit Target initialization, use [Project initialization](references/project-init.md).
When coordinating a managed round, read the coordinator entrypoint and start with
`be-replay status` in the canonical Target. Execute the single action shown.
For `dispatch_agent`, launch the named role with its task query and this skill.
As soon as the runtime returns the handle, send the supplied receipt and read
`status` again. Workers continue independently. When `action` is null, watch
with `status --after CURSOR --wait 30s` and listen for agent deliveries. At
`complete`, report the delivery result.
[Coordinator](references/coordinator.md)

## Work in your assigned role

If you were dispatched to a role, use its name to read only your assigned
guide. You can read this entrypoint directly when the runtime has no skill
invocation tool.

| Role | Owns | Reference |
| --- | --- | --- |
| `issue-analyst` | Read-only API grouping, event ownership, and review of newly inferred Replay strategies | [Issue Analyst](references/issue-analyst.md) |
| `api-implementer` | Complete Case and process task checks, Target repairs, rule proposals, and focused tests for assigned work | [Implementer](references/api-implementer.md) |
| `code-integrator` | Integrate candidates and perform assigned pre-final checks | [Code integrator](references/code-integrator.md) |

Use the exact recording, attempt, revision, and worktree supplied with the
assignment. Preserve sealed recordings, private evidence, and
engine-generated `progress.yaml`. [Source Session commands and receipt formats](references/session-regression.md)

## Decide what needs work

1. Before the first Replay, group uncatalogued paths. For each HTTP method
   and resolved Case pattern, check the first complete recorded Case against
   the Target route, handler and dependencies. Implement missing branches now.
2. During Replay, monitor progress. Deferred differences accumulate until the
   attempt stops. Then dispatch only the failed Case or task and retained
   findings. Known owners go directly to implementers. Ask the analyst for
   unresolved ownership and pending strategy reviews.
3. Read `case_review` for counts and the failure owner. Give each worker the
   exact `action.query`. Its `task.guide` and `failure.queries` lead to the
   evidence and delivery. Replay reports the first blocking JSON difference.
   The Target implementer checks the remaining fields and related uses of
   the same input. Finish the Case through its response, cancellation
   and any linked work after the response. Confirm unchanged sequences,
   test and commit repairs, and supply evidence for policy or binding changes.
4. Register each worker immediately and keep dispatching. Integrate all
   accepted changes together. Start a normal run only on `advance_required`.
   An eligible engine upgrade gets one retry with pending work preserved.

[Case dispatch and receipts](references/session-regression.md#confirm-assigned-cases)
· [Source events, Target SDK and recording corrections](references/source-target-integration.md)
· [Separate verification hooks from a production release](references/source-target-integration.md#separate-verification-hooks-from-a-production-release)

Compare ordinary values exactly after protocol decoding. Fix a divergent
generation site or computation first. For a separate protocol contract see
[rule evidence](references/rule-policy.md).

For waits that affect observable I/O or a task with `timer_review`, use the
[Target timers guide](references/target-timers.md).

After a failure, a new committed Target code change or recording-local Replay
plan can earn one fresh run after pending deliveries at the same Source sequence. For concurrency that an
existing wait or dispatch checkpoint can correct, publish the plan and follow
`status` to `advance_required`. Submit `engine_gap` only after actionable
repairs and plan adjustments for that failure are exhausted and the evidence
requires an engine change.
