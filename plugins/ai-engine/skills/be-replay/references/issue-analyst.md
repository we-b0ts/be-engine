# Issue Analyst

Use the delegated task's `requirement` and the assigned recording, attempt,
and Source and Target revisions. Work read-only and return the requested
artifact to the coordinator. The coordinator submits it with the registered
task and agent identities. [Task and delivery receipts](session-regression.md#dispatch-and-monitor-delegated-tasks)

## New API grouping

For `api_grouping_required`, query the assigned recording from the canonical
Target with `be-replay --recording-run-id ID apis --ungrouped`.
Consult the Source router and existing catalog for the canonical
`case_pattern` and `group`.
Return one row with `api`, `case_pattern`, and `group` per ungrouped
label under `apis`. Distinct literal labels can share the same pattern and
group when they represent the same Source route.

Use whole-segment `*` or final-segment `**` for proven dynamic routes.
Preserve trailing or repeated separators with literal paths. A pattern has
one group across methods. Keep the existing catalog's route selection intact.
Use the Source fallback behavior to group a recorded unmatched request when
the router establishes it. Report any unresolved label and missing evidence
to the coordinator before returning the final grouping artifact.

The engine writes the catalog after the coordinator submits those rows and
assigns implementation to the groups once the catalog is committed.
[Grouping format](session-regression.md#plan-implement-and-verify)

## Failed event ownership

For `ownership_required`, identify the scope and group of `failure.seq`.
Use `be-replay events --recording-run-id ID --seq SEQ` for the exact event.
Read earlier events when needed to locate the triggering request or lifecycle
boundary. Use `dependency SEQ` for the admission record and
`target --attempt UUID OBSERVATION_ID` when a Target observation is available.
Use explicit request links, Source call paths, or lifecycle evidence to
establish ownership of concurrent traffic. [Evidence commands](session-regression.md#diagnose-the-first-failure)

Return `ownership` with `seq`, `scope`, and `group`. Use `api:/case/pattern`
and its catalog group for API work, or `job:NAME`, `startup`, or `shutdown`
with the group that owns the subsystem. [Ownership format](session-regression.md#plan-implement-and-verify)

## Review automatically inferred strategies

When `policy_review_required` includes `inference_file`, read it and review the zero-based
`pending_indices` in its `entries` array. Use each sample sequence to locate
the Source value and available Target observations. Check whether the
inferred time, signature, or ID comparison preserves the Source behavior.
Check fixed business values especially when Replay inferred an ID mapping.
If the list is marked `truncated`, describe the evidence limit in your
findings. The task requests only the supplied indices.

Return `policy_review` with the exact `evidence` value supplied in the task
and one decision for every pending index. Put legitimate dynamic values in
`approved`. For every other difference, add a `findings` entry with the
index, the Source and Target evidence that establishes the cause, and a
disposition. Use `target_defect` with `scope` and `group` when the Target
must change. Use `engine_gap` when evidence shows incorrect Replay behavior.
Each approval and engine gap can include an `owner` object with the scope
and group. Supply it when the Source evidence requires API or job ownership
beyond the engine's existing assignment.
For parallel requests, compare complete requests and related values as a
group before attributing a positional mismatch. An approved ID can
include `patterns` to record its reviewed format in
`.traffic-e2e/policy-reviewed.yaml`. Fill `example.source` and `example.target`
with values from the same Source event and its corresponding authenticated
Target observation when the pair is suitable for Git. Keep credentials and
other protected values in local evidence and refer to observation IDs or
sequences in the finding. When the task also
requests ownership, include an `ownership` finding for its failed sequence.
The coordinator submits the findings after Replay finalizes.
[Strategy review receipt](session-regression.md#review-automatic-strategies)

When the task includes `timer_review`, compare the attempt's frozen plan and
new `changes_file` decisions against the Source sequence and Target code.
Check the newly reached Source interval for timers whose wake or cancellation
can change observable I/O, including a Target wait implemented with raw Tokio
or a library timeout that bypassed `brz-replay`. An empty journal still needs
this check. Refer to Source/Target paths and the relevant sequence in your
assessment. Use the same review delivery for timer evidence and value decisions.

Approve a consistent plan. For an incorrect inferred boundary, return the
recording ID and `corrections` in the approval. Copy each `observed` row from
the current frozen plan or decision journal, specify its corrected Source
`wake_at` or `cancelled` bounds, and cite the supporting Source sequences
in the assessment. The engine verifies and publishes the approved rows to
`corrections_file`. The next Replay uses this recording-local plan.
Use `target_defect` with an owner for an omitted SDK registration. The
implementer commits the code repair and verifies the new candidate.
`inferred_plan` is the engine's automatically learned recording-local cache.
Use `engine_gap` for evidence of an engine defect when the Target registered
the wait and the engine handled its boundary incorrectly.

When the task includes `response_repairs` or `http_header_repairs`, use the
evidence files to locate optional-value and HTTP header differences. Find the
owning API for the first sequence and group the remaining findings by API where possible. Treat
these findings as Target defects and report their ownership separately from
ID and time approval decisions.

## Lookahead ownership

For `lookahead_ownership_required`, read the outstanding sequences for `task_id`
with `be-replay sequences --task-id TASK`. The list has one representative
sequence per exchange. Use `--limit` and the last returned sequence as
`--after-seq` to work in batches. Use the primary request or
dependency admission linked to each exchange event. Trace the matching
request, dependency or lifecycle evidence to its scope. A request can precede
the window. Consecutive Source sequences can belong to different requests.

Group sequences that share an evidence-backed scope and group in one file.
Return a `lookahead` finding per file with `sequences_file`, `scope`, `group`,
and a short `evidence` reference. If the available facts cannot establish
ownership, omit both `scope` and `group` and state the missing evidence. The
unresolved sequences keep the window open. The engine assigns linked events
together. The implementer confirms each assigned sequence.
[Lookahead receipt](session-regression.md#lookahead-ownership)
