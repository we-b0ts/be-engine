---
name: be-replay
description: "Coordinate and verify backend rewrites against sealed Source traffic. Use for cross-language ports, API migrations, and compatibility replacements that need managed Replay and delegated analysis, implementation, and integration."
---

# Backend Replay

Start in the canonical Target with `be-replay status`. If assigned a task,
skip to [your role](#work-in-your-assigned-role). For a new project use
[initialization](references/project-init.md).

## Observe inputs once, compare their uses exactly

Trace IDs, tokens, signatures, expiry checks and branch decisions back to
their producer. When authorized to instrument Source, observe the original
draw once with its owner, stable site and format or time unit. On Target
wrap just the native expression, e.g.
`brz_replay::now!("jobs.due.now", Utc::now()).await?`. Keep formatting,
hashing, reuse and business decisions in application code. Never replace
the global clock or learn an ID mapping from downstream differences.
[Generated inputs](references/generated-inputs.md)

| Observable behavior | Check before capture and at the first failure |
| --- | --- |
| HTTP, SQL, Redis, spawned work | [Propagate Case context or a stable process task path](references/source-target-integration.md#choose-task-ownership) through clients, workers and cleanup. |
| Queued or periodic work | [Match scheduler delivery](references/scheduler.md) and handler dependencies separately from broker traffic. |
| A cache changes I/O | [Record cache decisions](references/coordinator-recording.md#local-cache) and [compute values locally](references/api-implementer-runtime-diagnosis.md#local-cache-and-runtime-state). |
| A wait changes I/O | [Trace registration, wake or cancel](references/target-timers.md) separately from business time. |
| Capture exited or missed evidence | [Classify the recording](references/coordinator-recording.md#choose-coverage) before backfilling. |

## Start or resume as coordinator

Follow the [coordinator guide](references/coordinator.md). Execute the single
action shown. For `dispatch_agent`, launch the named role with its query and
this skill. Submit the supplied receipt immediately on obtaining the handle,
then read status again without waiting for that worker. When action is null,
use `be-replay status --after CURSOR --wait 30s` alongside worker notifications.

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
4. Integrate accepted changes together. Start a normal run only on `advance_required`.
   An eligible engine upgrade gets one retry with pending work preserved.

[Case dispatch and receipts](references/session-regression.md#confirm-assigned-cases)
· [Source events, Target SDK and recording corrections](references/source-target-integration.md)
· [Separate verification hooks from a production release](references/source-target-integration.md#separate-verification-hooks-from-a-production-release)

Use [rule evidence](references/rule-policy.md) only for a distinct protocol
contract. Follow status for a retry after a repair or engine upgrade. Report
`engine_gap` with evidence when the engine cannot express the contract.
Distinguish `pre_final` from completed delivery. At `complete`, report the
recording, verified scope, corrections and delivery commit.
