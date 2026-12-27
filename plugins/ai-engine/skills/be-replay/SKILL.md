---
name: be-replay
description: "Instrument Source before traffic recording, diagnose capture failures, and coordinate managed Replay of backend migrations. Use for missing events or META, blocked sequences, recording corrections, and Target verification."
---

# Backend Replay

For a new project use [initialization](references/project-init.md). If assigned
a task, go to [your role](#work-in-your-assigned-role). Choose the phase from
the evidence you have.

Before starting either phase, check the [engine notification route](references/engine-notification.md).
If none is defined, ask the user how to notify the maintainer. Target collects
evidence, reports the gap and verifies the supplied fix. Engine source access
is not assumed. Notify promptly, [finish independent work, then wait](references/engine-notification.md#finish-independent-work-then-wait)
for the engine upgrade. Leave affected work blocked.

## 1. Recording

- Before the first capture, follow the [Source instrumentation checklist](references/source-recording.md).
  Trace entrypoints to transports and effects back to independent inputs.
  Include startup, scheduled work, asynchronous children and cancellation.
  Probe ownership and event coverage before a long run.
- If capture stopped, [find the first cause](references/coordinator-recording.md#recorder-exited-early)
  before replacing the container. For missing data, [choose coverage](references/coordinator-recording.md#choose-coverage)
  and fix the recording path for future batches. Verify the new image with
  the original failing trigger. Keep incomplete and sampled results separate.
- For both phases, [observe independent inputs once](references/generated-inputs.md).
  For [protected draws](references/generated-inputs.md#referencing-protected-inputs)
  use a typed `reference` with the same site on both ends. Probe the selector
  on a complete Case. Wrap the native Target expression once and compare
  downstream uses exactly.
  Keep protocol encoding in adapters and SDKs.

## 2. Replay

Start with `be-replay status` in the canonical Target. Use the
[coordinator guide](references/coordinator.md) for commands and gates.

1. **Initial review.** Group uncatalogued routes. Check one complete Case per
   method and resolved pattern against the registered handler and dependencies.
   Implement missing branches together. Check [recorded job kinds](references/scheduler.md)
   and [timer transitions](references/target-timers.md#find-a-recorded-wait).
2. **Running.** Monitor progress. Deferred differences accumulate until stop.
   When idle, follow `watch.command` alongside worker notifications.
   Read `watch.reason` before resuming. A historical result has no watch.
3. **Blocked.** Use `case_review.owner` and `failure.queries` to
   [diagnose the first divergence](references/api-implementer-diagnosis.md).
   For `generated_context` run `failure.queries.inputs`. Check the frozen
   owner, site and occurrence. At exit check every reported `unconsumed`
   site across assigned Cases.
   For requests check owner, command, transaction and order before values.
   Use `comparison` for the failed candidate and `byte_changes` to find
   related fields to check. If `seq_role` is `first_finding`, that event
   already ran. Read
   [all retained findings](references/session-regression.md#read-failed-assertions)
   via `findings.query`. Route each Case or task to its implementer, including
   independent repairs observed before the blocker.
   Check through cleanup, including work after the response. Escalate
   unresolved ownership or requested strategy reviews to the analyst.
4. **Dispatch and retry.** At any phase execute the current action. For
   `dispatch_agent`, send the named role the exact `action.query` and this
   skill. Submit the receipt when the handle arrives and refresh status
   immediately. Implementers follow `task.next_cases` for the
   [full Case list](references/session-regression.md#implementer-handoffs).
   Integrate accepted changes together. Follow `advance_required`
   for retries. [Case dispatch and receipts](references/session-regression.md#confirm-assigned-cases)
5. **Report.** Distinguish `pre_final` from completed delivery. Report
   recording, verified scope, corrections, exclusions and candidate commit.
   [Separate verification hooks from production](references/source-target-integration.md#separate-verification-hooks-from-a-production-release)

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
