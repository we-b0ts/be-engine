# Implementer

Trace [generated inputs](generated-inputs.md) before capture or when an ID,
time, signature or derived value differs.

Use the engine-assigned group, `assignment_id`, and Case or process task scope.
The coordinator binds the assignment to the recording and Target attempt.
Edit and test within the assigned `.traffic-e2e/local/rewrite-worktrees/api-implementer-<n>`
worktree under the canonical Target root. Keep its name and base for work
under the same reservation.

1. Read the assigned Case sequences with `be-replay sequences --assignment-id UUID`.
   To limit the list to an API, use `--scope 'api:/case/pattern'`. The engine
   already selected the Case, including its deferred findings. Use an ownership
   claim only if a required dependency has no recorded or corrected owner.
   Use `task.api_cases` to distinguish methods sharing a scope. Follow
   [`task.next_cases`](session-regression.md#implementer-handoffs) until
   absent. For initial work, verify the handler and all
   branches reached by each selected Case before the first run.
   [Source events, context and corrections](source-target-integration.md)
   [Diagnosis and request lookup](api-implementer-diagnosis.md)
2. Before editing, read the [Target code rules](target-code-rules.md) and apply
   the required [Source collection compatibility](target-code-rules.md#source-collection-compatibility).
   Return any Source-proven [startup inputs](api-implementer-startup-inputs.md)
   to the coordinator.
   For queued jobs or unexpected broker Redis calls, check [scheduler matching](scheduler.md).
   For observable waits and shared deadlines, follow [Target timers](target-timers.md).
3. Review one complete execution before asking for another run. For a process
   task, the assignment can contain only the blocking exchange. Resolve its
   Source task ID and delivery from the dependency metadata. Trace that
   execution in the sealed events through completion, cancellation or capture
   stop. Include parallel children, stream reads, timers, writes, cleanup and
   notifications. Keep retries and concurrent deliveries of the same job
   separate. Compare remaining branches offline even when Replay stopped
   early. Distinguish static checks from events actually matched in Replay.

   Compare the assigned Case's Source inputs, outputs and downstream dependencies
   against the Target path, including the seqs after the failure and any
   deferred findings linked to the Case. Implement missing or
   mismatched behavior. Trace the earliest difference to its input. Prepare a rule proposal when evidence establishes that
   Replay needs an explicit policy change.
   Run focused tests for changes and first-run API reviews through normal
   Target entrypoints. [Confirm assigned events](api-implementer-diagnosis.md#confirm-assigned-events)
4. Return the `assignment_id`, a file with the exact Source sequences addressed,
   and the result for those sequences. Include the commit ID and tests for a
   code fix or the format and rule result for unchanged sequences.
   Submit explicit rules through the rule-plan workflow. For a recording-local
   dependency ownership or task binding correction, include the recording ID,
   the corrected Case or task, the evidence sequences, and the config commit. Submit an engine gap when actionable work for the
   failure is exhausted and the engine needs a new capability or repair.
   [Implementation delivery](api-implementer-delivery.md)

Clippy, standalone builds, and review-check commands are prohibited during
implementation.

The coordinator registers the delivery against the worker's assignment and
dispatches the code integrator when the engine requests a candidate.
