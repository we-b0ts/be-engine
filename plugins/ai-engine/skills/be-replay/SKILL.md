---
name: be-replay
description: "Coordinate and verify backend rewrites against sealed Source traffic. Use for cross-language ports, API migrations, and compatibility replacements that need managed Replay and delegated analysis, implementation, and integration."
---

# Backend Replay

Use `be-replay` to verify a Target against a sealed Source recording.
The recording owner supplies the sealed directory under
`.traffic-e2e/local/artifacts/recordings/<run-id>/`. [Recording handoff](references/coordinator-recording.md)

When an in-process cache can change which dependencies a request reaches or
what it returns, evaluate Source instrumentation before recording and plan the
Target cache integration. [Source recording](references/coordinator-recording.md#local-cache)
· [Target cache use](references/api-implementer-runtime-diagnosis.md#local-cache-and-runtime-state)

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
| `api-implementer` | Window sequence confirmations, Target repairs, rule proposals, and focused tests for assigned work | [Implementer](references/api-implementer.md) |
| `code-integrator` | Integrate candidates and perform assigned pre-final checks | [Code integrator](references/code-integrator.md) |

Use the exact recording, attempt, revision, and worktree supplied with the
assignment. Preserve sealed recordings, private evidence, and
engine-generated `progress.yaml`. [Source Session commands and receipt formats](references/session-regression.md)

When Replay stops, the coordinator routes the failed Case and retained deferred
findings to their known API or process task implementers. The first failure also
selects the first unconfirmed Case per API through the rest of the recording.
Later failures can open a new one-minute window in Source time and select the
first unconfirmed Case per API within it. Workers read their sequences on demand
with `be-replay sequences --assignment-id UUID`. Use a separate ownership task
only for evidence whose Source owner remains unresolved. Deferred differences
accumulate during an active attempt. [Case dispatch and delivery](references/session-regression.md#confirm-assigned-cases)

Register each dispatch as soon as the runtime returns its handle, then read
`status` for the next ready assignment. A normal Replay becomes available
after all assigned Cases and tasks deliver. An eligible engine upgrade earns
one retry and preserves pending deliveries.

Replay infers time, authenticated values, and ID correspondences at aligned
value positions. The coordinator dispatches the analyst to review new
strategies at the first mismatch or after a full pass. Commit accepted
strategies in `.traffic-e2e/policy-reviewed.yaml`. [Automatic comparison and review](references/rule-policy.md)

For waits that affect observable I/O or a task with `timer_review`, use the
[Target timers guide](references/target-timers.md).

After a failure, a new committed Target code change or recording-local Replay
plan earns one fresh run at the same Source sequence. For concurrency that an
existing wait or dispatch checkpoint can correct, publish the plan and follow
`status` to `advance_required`. Submit `engine_gap` only after actionable
repairs and plan adjustments for that failure are exhausted and the evidence
requires an engine change.
