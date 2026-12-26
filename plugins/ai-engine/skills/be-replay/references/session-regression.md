# Source Session Regression

The commands and receipts below apply to a managed round for a sealed
`traffic-e2e record` session. Read the [coordinator workflow](coordinator.md)
for role dispatch and handoffs.

## Run the selected recording

The external recording owner stops the recorder normally, letting it stop
Source and seal the run, then hands over the full recording directory.
Preserve the manifest, `events.tsv`, dependency data, and payload segments
together. Follow the
[recording handoff](coordinator-recording.md) for missing or incomplete evidence.

From the canonical Target, use `status` to locate the round or start one from
the configured `project.delivery.pr_base`. Select the sealed recording by its
14-digit directory name under `.traffic-e2e/local/artifacts/recordings/`. Obtain
explicit caller approval before supplying `--user-confirm`.

```sh
be-replay --target-root /absolute/target status
be-replay --target-root /absolute/target run --user-confirm --recording-run-id 20261123161021
```

The confirmed command creates a `codex/replay/YYYYMMDD-N` work branch and
selects the recording. Read `status` after the start receipt. For uncatalogued API
paths, the engine requests a delegated grouping and a commit of the resulting
catalog before dispatching implementers. Start Replay at `advance_required`.
On a named work branch, use
`be-replay switch-recording-id ID` to change the active recording in the
current checkout. Plain `status` and `run` use the active recording.
Switching back restores that recording's run key, attempts, and assignments.
Switching recordings clears delegated-role and implementer registrations.
Check the runtime before registering any previously launched agent again.
The catalog and API implementation backlog follow the branch across recordings.
Every new attempt launches an isolated Target on
the current committed code and replays from Source launch.
One Source timeline interleaves startup, readiness, concurrent ingress,
dependency admissions and deliveries, notifications, and shutdown. Replay
advances by sequence when the matching Target request or delivery receipt is
ready. Sequence numbers can have gaps. Use the primary request's
`exchange` reference to join its response events. Source offsets measure
recorded time for investigation. Replay adds zero delay for those intervals.
Real application waits and I/O still take time.

HTTP gateway rules select ingress at capture time. The API catalog in
`.traffic-e2e/apis.yaml` labels counts by method and route, using the literal
path for requests without a catalog match. Startup and background traffic
are verified on the same timeline.

## Inspect a Replay attempt

```sh
be-replay --target-root /absolute/target status
be-replay --target-root /absolute/target status --with-assignments
be-replay --target-root /absolute/target status --recording-run-id ID --run-key KEY --attempt-id UUID
```

`status` reports the current round and attempt. `status --recording-run-id ID`
previews a different recording and provides its selection command. For an
earlier attempt in the selected round, pass its exact `--attempt-id`.
Supply the recording ID and run key when reading a different round.
Status includes `recording_id`, `state`, `phase`, `progress`, `session`, and
`action`, with `failure` when available. Read the top-level `phase` to
distinguish Replay preparation, Target build, Target startup, event matching,
and finalization.
Before the first attempt, `phase` and `progress` are `null`.

`progress.last_seq` is the last reached Source sequence, and `end_seq` is
the recording's final sequence. Source sequences can have gaps. A new
attempt has `last_seq: null` before reaching its first sequence.
`previous_last_seq` gives the preceding attempt's endpoint when available.
If `failure.previous_attempt` is present, use its attempt ID and revisions
to compare a previously reached sequence with the current failure.
When present, `failure.later_source_seq` identifies an exact match for the
timed-out request on another Source connection. Inspect both dependencies
before deciding whether the order reflects a Target or Replay issue.

`progress.cases` gives numeric `completed` and `total` counts for ingress
requests, excluding readiness checks. Matching a recorded cancellation counts
as completing the exchange. `progress.apis` gives `verified` and `total`
counts for API labels. A label is verified once every recorded primary
exchange under it has completed or matched its recorded cancellation.
An unavailable count appears as `null`.

| State | Meaning and action |
| --- | --- |
| `not_started` | This recording and run key have no registered attempt. Follow the returned action to prepare or start Replay. |
| `running` | Replay is active. Check the running process and use the returned status query to inspect progress. |
| `interrupted` | The attempt ended without a terminal result. Start a fresh full attempt using `action.command`. |
| `failed` | Read `failure` for the first divergence and follow `action` for the current workflow step. |
| `passed` | The selected attempt completed full Replay verification. |
| `candidate_changed` | The latest result covers earlier Target code or inputs. Follow the current action to verify again. |

`action.kind` identifies the next step on the path to Replay.
`action.command` contains the arguments for an available `be-replay`
invocation. Run `command_after_approval` after caller approval. `action.query`
reads supporting state. Pass the task query to the assigned role. Historical attempts have `action: null`.

Current status gives one action and an opaque `action_cursor`. Execute the
action, send its conditional receipt, then read bare `status`. A change of
action or waiting reason advances the cursor. Ordinary sequence progress
leaves it unchanged. When idle use `watch.command`, usually
`status --after CURSOR --wait 30s`. A timeout sets `timed_out: true`.

- `replay_running` and `awaiting_work` allow monitoring alongside worker notifications.
- `awaiting_agent` names the registered specialist. Collect its result or
  wait for `check_agent`. At `delivery_held` the result is recorded and the
  engine will issue `submit_delivery` when ready.
- `unchanged_action` on timeout means a pending operation was already shown.
  Read bare `status` and check for an existing handle before acting again.
- A historical query or warning about a missing Case index has no watch.
  Inspect the selected evidence or repair the missing index before continuing.

`run` starts a detached process and returns one JSON receipt when the attempt
is queryable. A gated start returns `accepted: false`. Both point to
`next.command: ["status"]`. Use `run --wait` for the foreground final report.

Bare `status` gives the next coordinator action. `case_review` summarizes
the initial or findings batch, pending Cases, pending sequence references,
ready changes and the failure owner when resolved. Counts refer to scheduled
references. Use `sequences --assignment-id UUID` to expand full membership.
The `handoff.window` bounds in expanded diagnostics span the selected evidence.
Intervening events do not become assignments.

`status --with-assignments` expands `handoff.assignments` with worktrees,
worker states, scopes and sequence counts. Integration inputs appear in
`handoff.fixes` and `handoff.rule_plans`. Use `sequences` to read the full
list when an item contains only the count.

| `action.kind` | Coordinator responsibility |
| --- | --- |
| `checkout_target_branch` | Check out a named branch. |
| `select_recording` | Select the exact sealed recording. |
| `confirm_regression` | Obtain caller approval and use `action.command_after_approval` from the pull-request base. |
| `switch_recording` | Run `action.command` to select a different recording on the current branch. |
| `configuration_commit_required` | Review the paths in `action.details.files`, commit the intended configuration, and check `status` again. |
| `setup_required` | Route the reported blocker to its owner. Submit the supplied receipt for a repair on the same commit, then read `status`. |
| `engine_update_required` | Follow up on the engine issue and install the revision that addresses it. |
| `restore_candidate` | Restore the registered Target candidate and check `status` again. |
| `dispatch_agent` | Launch the named role and report the runtime handle immediately. |
| `notify_agent` | Forward the updated task query to the registered implementer and acknowledge it. |
| `check_agent` | Observe the named handle and report its runtime state. |
| `submit_delivery` | Submit the named agent’s artifact with the supplied command. |
| `advance_required` | Start a full Replay with `action.command`. |
| `publish_progress_required` | Run `action.command` to publish progress from the passing attempt. |
| `progress_commit_required` | Commit the generated path in `action.details.files` and read `status`. |
| `complete` | The checked candidate passed Replay and its progress is committed. [Pre-final validation and Replay](coordinator.md#pre-final-validation-and-replay) |

The engine checks that `.traffic-e2e/project.yaml`, `.traffic-e2e/apis.yaml`,
the effective policy, and `.traffic-e2e/policy-reviewed.yaml` are committed
before `run`, `plan`, and candidate publication. Paths in
`action.details.files` are relative to the Target root.

For a failed sequence, follow `advance_required` and inspect its reason.
Eligible changes include `target_code_changed`, `timer_plan_changed` and
`primary_dispatch_plan_changed`. The engine can also recognize evidence
at the failed boundary as `generated_input_added`, `task_parent_added`,
`mysql_literal_added` or `http_exchange_added`. These restore a draw,
parent edge, verified binary literal or explicitly derived HTTP exchange.
Disclose derived responses. Editing an unrelated recording or sequence
does not establish a repair. Finish pending integration as directed. The retry compares inputs with the failed
attempt. Reusing those inputs after another failure does not earn another
retry, and outstanding sequence confirmations stay pending.

Each eligible committed engine revision gets one retry per round.
Pending deliveries survive this retry. Evidence-backed
gaps from an earlier engine can be carried into the retry for verification. The action gives
`action.details.target_commit` and `action.details.pending_engine_gaps`.
For other engine retries, the Target code must match the failed attempt.
Configuration-only commits are eligible. Follow the current `status` action
for API dispatch and Case confirmation. When it returns `advance_required`
with `action.details.reason: engine_changed`, run the fresh attempt.
Status checks the upgraded engine's retry before pending review from the
failed attempt. An eligible retry supplies new inference evidence. When only
older engine gaps remain and the retry is blocked, resolve the gate in
`action.details.retry_blocked_by`.

## Dispatch and monitor delegated tasks

A `dispatch_agent` action names one role and task. Hand the worker
`action.query` (for example, `be-replay task TASK_ID`) for its full inputs.
Fill in the receipt as soon as the runtime returns the handle.

```json
{"kind":"task_dispatch","task_id":"TASK","agent_handle":"HANDLE","state":"started","action_cursor":"CURSOR"}
```

Submit it with `report --file FILE`. Keep the original cursor when retrying
the same receipt. Both `report` and `plan` acknowledge with
`{"accepted":true,"recording_id":"ID","next":{"command":["status"]}}`.
An analyst or integrator that finishes later can be reported independently
of the currently displayed action.

```json
{"kind":"task_status","task_id":"TASK","agent_handle":"HANDLE","state":"delivered","artifact":"/absolute/delivery.json"}
```

For `check_agent`, copy the issued receipt and report the actual runtime state.
Use the runtime's actual handle and include an absolute `artifact` path only
for a delivered specialist. `submit_delivery` supplies the command for the
returned file when the attempt is ready. An exit before delivery releases
the registration. After delivery, a late exit or a different artifact is
rejected. A duplicate submission of the same conditional receipt is safe.
[Delivery formats](#plan-implement-and-verify)

## Read failed assertions

1. Use `findings.query` from status for the attempt. Implementers use
   `task.guide.findings` from their task for assigned positions. Run each
   array as arguments to `be-replay` in the canonical Target. A separate
   worktree can pass `--target-root`. Follow `next` unchanged until absent.
   If you change the sequence filter, start from the pinned first query.
   When the assignment changes, fetch its task again. A cursor belongs to
   the previous selection and can skip evidence outside that selection.
2. For each page use `queries.events` to see the Source events together.
   Use `queries.targets` for the available Target dependency observations.
   Group by owning Case or process task. Check fields and related consumers
   together. Keep post-response work in scope. Page order reflects publication.
3. `attempt_findings` counts the whole attempt even on filtered pages.
   `omitted` counts unretained rows. Under pressure each stream reserves
   space for the first 4,096 distinct failed positions. A later Case can
   appear even when earlier fields were dropped. Read to the end. When
   `omitted` is positive, check sibling fields in the assigned responses
   even if a page names only one. A `location_omitted` row still gives the
   owning sequence. A `response_limit` row marks another difference after
   64 locations in one plain JSON response. When `limited_responses` is
   positive, `count` is a lower bound. Inspect the entire response in the
   assigned Case. Recheck after stop and name any evidence gaps. An empty
   page cannot confirm unexecuted work. The next managed Replay verifies fixes.

If `failure.seq_role` is `first_finding`, the failed assertion was already
observed and the timeline could finish. For a true blocker, also investigate
`failure.queries` even if the findings page is empty. Resolve any earlier
causal difference first. A newer setup failure has its own action and does
not erase the previous business findings. Keep the returned attempt selectors.

### Example with an earlier difference and a later stop

Suppose seq 9 has a dependency header difference, seq 11 has two incorrect
JSON fields and seq 24 is waiting for a request. Use the returned event
queries for 9 and 11 and the Target observation for 9. Check whether one
producer supplied the header and both fields. For 24, open `failure.queries`
and compare arrivals against the expected admission. The three earlier
differences remain actionable even if 24 belongs to another task. Record
the observed differences, the earliest proven cause and the outstanding
wait separately. A later unobserved call still needs Replay.

For a focused check after reading the full findings, use the recording,
run key and attempt from the returned `findings.query`. Keep the blocking
event separate from the two earlier assertions.

```sh
be-replay findings --recording-run-id "$RUN" --run-key "$KEY" --attempt "$ATTEMPT" \
  --seq 9 --seq 11
be-replay events --recording-run-id "$RUN" --seq 24
```

## Diagnose the first failure

Retain `recording_id`, `session.attempt_id`, `failure`, and `action`. The
expanded `failure` can give `seq`, an `expected` event summary, a `reason`, and
a `target_observation_id`. `expected.kind` identifies the expected event.
`expected.dependency_sequence` identifies the corresponding dependency
admission when available. Run `failure.queries.inputs` when present to
check [generated inputs](generated-inputs.md#diagnose-the-first-divergence)
with the ownership and corrections frozen for that attempt.
For a missing request, `observation_role: pending_request` identifies a
Target request that was waiting when the Source sequence timed out. Current
engines select retained evidence from the expected protocol, host and port.
Check the command and arguments to establish how that request relates to the
Source timeline. Compare the concurrent `request_context.arrivals` in
expanded status or the assigned task. Check `comparison` for a failed
candidate and use `byte_changes` only as leads. Both use zero-based native
positions. Follow the [diagnosis checklist](api-implementer-diagnosis.md).
For timer-dependent work, compare the expanded `planned_timer_wakes` and
`optimistic_timer_wakes` against the blocked sequence and task stream.
A failed `run --wait` with a Replay result prints JSON before exiting unsuccessfully.
Use its top-level `failure` and `failure.queries` just as in `status`.
When `failure.seq_role` is `first_finding`, the timeline finished. The seq
locates the first retained repair. Check every assigned Case with findings.
Do not infer that Target failed to issue a request at that position.
For `setup_required`, the coordinator uses the reported error to resolve the
recording, configuration, or launch inputs. For a failed Target image build,
give the code integrator the attempt evidence. Read `status` after committing
the build repair. A forward change confined to the Target's `Cargo.lock`
can resume the original candidate verification. If the registered candidate
failed compilation before playback, have the original integrator review a
forward build fix and resubmit the same candidate receipt with only `commit`
changed to the repaired HEAD. Keep all original deliveries and checks.
For an environment repair on
the same commit, submit the issued `setup_resolved` receipt. The next
`status` determines when to run. `failure.seq` identifies the
failed Source read or preparation position when available.
When `failure.origin` is `engine`, route the failure to the Replay engine
owner. An eligible engine update can be replayed without Target confirmation.
For `reported_engine_gap`, `action.details.seq` locates the reported blocker,
`group` identifies the reporting group, and `reported_engine_revision`
identifies the Replay engine that produced the evidence. Use `status --with-assignments`
for the original `handoff.engine_gap.evidence` when routing the issue.
The top-level `engine_revision` describes the current CLI.
`session.engine_revision` describes the selected attempt. When the engine
is already updated, `retry_blocked_by` identifies any remaining retry gate.

Before the first attempt, select the earliest request for each HTTP method
and resolved catalog pattern. Check the complete Case, including the primary
response or cancellation, linked dependencies, observed timers and work after
the response through Source Stop. Require the primary request last or together
with all members. Run focused Target tests for each implementation.

At a stop, use the failed event and retained deferred differences. Resolve
the owning Case or process task using recorded identities and frozen ownership
corrections. Route known owners directly. Request analysis only for unresolved
ownership or a separate review action. Use `failure.queries` for available
evidence and `task.guide` for the assignment. Check the earliest divergence
and remaining members together. No elapsed-time interval selects work.

The analyst and implementers run evidence queries from the canonical Target
or provide `--target-root /absolute/target`.

- `events --recording-run-id ID --seq SEQ` reads the exact Source event.
  Repeat `--seq` to read multiple exact positions. Explicitly selected server
  push deliveries appear even without `--with-push-event`.
  Use `--sequences-file FILE` in place of `--seq` to read a nonempty sequence
  list from `sequences` or a receipt. Pages return unique positions in Source
  order, 50 by default and up to 200 with `--limit`.
- Use `events --event-type scheduler` for [job actions](scheduler.md) and
  `events --event-type source_timer` for [timer transitions](target-timers.md#find-a-recorded-wait).
  The type filter also applies to explicitly selected sequences.
- `events --recording-run-id ID --from-seq SEQ --window-seconds 60` reads
  the surrounding Source window. Start before the expected event. Continue
  with `--after-seq` set to `next_after_sequence`, keeping the start, window,
  and push visibility options. Default pages hide server push delivery events.
  Add `--with-push-event` to show them. Client
  requests such as `PUBLISH` and `SUBSCRIBE` are always visible. This display
  option applies to the event query. Use `--payload` only for a specific
  primary HTTP payload, scheduled job argument or result. Keep values private.
- `dependency --recording-run-id ID SEQ` reads the protected semantic request
  and result for a dependency's **admission** sequence. The exact Source event
  may identify it in `dependency_sequence`.
- `apis --case-pattern '/reports/*' --from-seq FROM --through-seq THROUGH`
  locates the first primary request for that catalog pattern across methods.
  The bounds include both endpoints. The `request` gives `request_seq`, actual
  `method`, `path`, `offset_micros`, and `exchange` for related Source events.
  Repeat with `--after-seq` set to `next_after_sequence`, keeping the original
  bounds, until `request` is `null`.
- `target --attempt UUID OBSERVATION_ID` reads an authenticated Target
  observation for the active recording using the exact attempt and observation
  ID. For another run, append `--run-key KEY --recording-run-id ID` to
  select the registered attempt without changing the active round.
  `failure.queries` already includes the selectors. Pass them through unchanged.
  Use `--report /absolute/report.json` to read a specific report file.

Use the exact event link or relevant Source call path when confirming
ownership. For diagnosis, implementers trace assigned events to the observed
Target call or response. Later Source events receive verification credit when
a fresh Replay reaches them. Share sequence references and bounded facts,
keeping protected contents private.
See [dependency diagnosis](api-implementer-dependency-diagnosis.md),
[runtime diagnosis](api-implementer-runtime-diagnosis.md), and
[rule diagnosis](api-implementer-rule-diagnosis.md) for protocol-specific decisions.

## Plan, implement, and verify

For the `api_grouping_required` task, the Issue Analyst supplies a complete
list of groupings for the recorded uncatalogued APIs. The coordinator submits
those rows with `be-replay plan --findings FILE` and the registered task and
agent identities.
The proposed pattern must match the recorded path. Static routes use literal
paths. Several literal paths for a dynamic route can share a pattern and
group.

```json
{
  "task_id": "grouping-task-id-from-status",
  "agent_handle": "agent-a1b2c3",
  "apis": [
    {"api":"POST /reports/42","case_pattern":"/reports/*","group":"reports"}
  ]
}
```

The engine writes `.traffic-e2e/apis.yaml` and records implementation work
by method and pattern. Commit the updated catalog as requested by
`configuration_commit_required`. Previously catalogued paths reuse their
group. An HTTP method first seen in a later recording for a tracked route
becomes an implementation task in its existing group.

For the `ownership_required` task, submit the analyst's ownership for the
failed sequence, together with that task and its registered handle.

```json
{
  "task_id": "ownership-task-id-from-status",
  "agent_handle": "agent-d4e5f6",
  "ownership": {
    "seq": 42,
    "scope": "job:cache-refresh",
    "group": "cache-refresh"
  }
}
```

Use `api:/case/pattern` with the catalog group, `job:NAME` with its
implementation group, or `startup` or `shutdown` with the corresponding
group. Group names use 1–128 ASCII letters, digits, periods, underscores,
or hyphens.

### Review automatic strategies

Dispatch `policy_review_required` at the first mismatch when Replay has new
value strategies or timer evidence linked to the failed sequence. After a
full pass, review new value strategies. For value strategies the task provides a
local `inference_file`, its `evidence` digest, and `pending_indices` into
the file's `entries` array. Only the supplied indices require a decision.
When `ownership_required` is true, the same analyst can also return the
failed event's ownership.

If the task contains `timer_review`, return a sibling `timer_review` object in
the same `--findings` receipt. Include its finalized evidence digest, an
assessment referring to the actual code and sequence, and a disposition. This
example routes a missing timer registration to its job owner.

```json
{
  "task_id": "task-id-from-status",
  "agent_handle": "registered-analyst",
  "timer_review": {
    "evidence": "timer-evidence-digest-from-status",
    "assessment": "At seq 42 the Target polling loop uses a Tokio interval for the next recorded dependency read. Its site is absent from the frozen plan and the attempt journal.",
    "disposition": {"kind": "target_defect", "scope": "job:cache-refresh", "group": "cache-refresh"}
  }
}
```

Use `{"kind":"approved"}` after checking the occurrences shown in
`nearby_wakes` and `changes_file`. A timing correction must name one of those
occurrences. The next attempt can verify the correction before the broader
batch is confirmed. Include a sibling `policy_review` when the task also
has pending value indices. [Timer analysis](issue-analyst.md#timer-review)

For a timing correction, include the task's `recording_id` and a
`corrections` array inside `timer_review`. The following example moves an
observed wake to the Source sequence that triggered the matching read.

```json
{
  "recording_id": "recording-id-from-status",
  "evidence": "timer-evidence-digest-from-status",
  "assessment": "The Source read starts at seq 45. The Target polling timer woke at seq 42 before its recorded predecessor completed.",
  "disposition": {"kind":"approved"},
  "corrections": [{
    "observed": {"site":"poll","stream":"refresh","occurrence":1,"consumed_through":0,"wake_at":42},
    "wake_at": 45
  }]
}
```

Keep the complete observed row from the current attempt's
`frozen_plan.learned` or `inferred_decisions`. Use one new `wake_at` or a
`cancelled` object with Source `after_seq` and/or `before_seq` bounds.
The engine verifies each anchor against the selected recording and merges
the approved occurrences into
`.traffic-e2e/local/timer-plans/<recording-id>/reviewed.yaml`. Follow `status`
for Target checks and any remaining batch work before Replay. Resubmitting
the same receipt for the same attempt returns an acknowledgement.
Target implementation repairs follow the normal commit and candidate flow.

After the attempt finalizes, refresh `status` and submit the findings with
`be-replay plan --findings FILE`. If the evidence changes during
finalization, have the analyst confirm the entries in the finalized file.
Copy the current digest into `policy_review.evidence`. Supply each pending
zero-based index once, as an entry in `approved` or `findings`. Each
finding needs evidence and either a `target_defect` disposition with an
owner scope and group or an `engine_gap` disposition. Replay binds the
finding to the Source sample sequence from the inference file.
Supply an `owner` object with `scope` and `group` on an approval or inside
an engine-gap disposition when Source evidence requires an explicit owner.
For an approved ID you can attach `patterns` as a single
whole-value regular expression or a list of alternatives. Copy an actual
paired occurrence into `example.source` and `example.target` when the values
are suitable for Git. Use the Source event and its corresponding
authenticated Target observation. Keep protected values in local evidence.

```json
{
  "task_id": "policy-review-task-id-from-status",
  "agent_handle": "agent-d4e5f6",
  "policy_review": {
    "evidence": "digest-from-status",
    "approved": [{"index": 0, "patterns": "msg_[0-9]+"}],
    "findings": [
      {
        "index": 1,
        "evidence": "The Source request and Target observation show different fixed channel settings. The Target reads the wrong configuration field.",
        "disposition": {"kind": "target_defect", "scope": "startup", "group": "startup"}
      },
      {
        "index": 2,
        "evidence": "Both sets have the same keys, but Replay paired concurrent requests by arrival order.",
        "disposition": {"kind": "engine_gap"}
      }
    ]
  }
}
```

The engine writes accepted strategies to `.traffic-e2e/policy-reviewed.yaml`.
Commit any updates when `configuration_commit_required` lists the file.
Its tracked descriptors let subsequent attempts skip the same reviews.
Use `handoff.policy_findings` for open counts. Its `items` in
`status --with-assignments` give finding IDs, evidence and disposition.
The assigned implementer investigates every decision. For an approval or
engine gap, submit a `policy_checks` receipt.
Include the applicable IDs in the `policy_findings` array on each
implementer fix for a Target defect. The engine requires those fixes in the candidate. An
engine gap requires an updated engine. A repeated inference stays with the
open finding. A fresh attempt verifies it once Replay reaches the Source
sample and the finalized, complete inference trace shows the difference is gone.

```json
{
  "kind": "policy_checks",
  "group": "startup",
  "assignment_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  "findings": ["sha256:policy-finding-id-from-status"],
  "checks": ["Compared the matching Source and Target requests and verified that each channel used its paired credentials."]
}
```
For a decoded document field, review identity uses the rule, codec, field
pointer, and format when present. A URL query member adds its own path inside
that field. The outer location and sample sequence stay in the inference
evidence. A single confirmation applies across carriers and recordings that
yield the same field strategy. Each Replay builds its own ID correspondences
from the observed values. For a whole Redis script argument, the engine
groups the approval under the script's SHA-1 and one-based Lua `ARGV` index.
`EVAL` uses the digest of the original script bytes. `EVALSHA` supplies that
same digest. Other whole values and protocol fields use `native`.
The engine reads the flat version 1 format and writes grouped version 2 when
it publishes approvals.

```yaml
version: 2
codecs:
  json:
    /link:
      - kind: identity
        member: url.query:/id
        patterns: 'msg_[0-9]+'
redis:
  scripts:
    0123456789abcdef0123456789abcdef01234567:
      argv:
        1:
          - kind: identity
            codec: scalar
```

Reviewed patterns and examples document the analyst's confirmation. Keep
executable translation rules and corrections in the policy selected by
`project.policy`. [Rule corrections](rule-policy.md)

Managed outbound HTTP checks the normalized host and port, method, path,
query parameters and decoded body. Trace changing application values to
[generated inputs](generated-inputs.md).

A completed plain JSON response can expose multiple `response_body` rows
and let later Cases run in the same attempt. These are failed assertions.
Trace `pointer` and `change` to their producer. For `array_length` or
`array_order`, compare membership and sorting before matching indices.
Review sibling fields and other consumers of the same input together.
A status mismatch, invalid payload, explicit contract or identity binding
can still block at its own sequence. Inspect the blocker as well as earlier
findings. Never infer a pass from reaching the end.

For managed JSON responses, differences among a missing field, `null` and
an empty string are deferred. An empty array in an object can also be
deferred against a missing field or `null`, in either direction.
The evidence retains the JSON Pointer and the two states, including
`empty_array`. Preserve explicit field rules, array contents and order.
A meaningful value paired with an empty value fails the body contract. Ordinary
HTTP response headers and outgoing dependency request headers also defer to
repair. The [findings query](#read-failed-assertions) lists sequences,
affected header names or JSON pointers and optional-value states.
Identify the first sequence's API or job owner while
Replay is running. Use the finalized evidence to group the remaining
findings. Submit `ownership` after the attempt finishes. A repair-only
action uses `ownership_required` with a zero `pending_count`. These differences require
Target repairs even when the attempt consumed every Source event.

### Recording timer plan fix

When the Target already registers the SDK checkpoint, a validated change to
the recording's local timer plan can resolve its timer finding. The assigned
implementer supplies the receipt and the coordinator runs `report --file`,
then reads `status`. The engine freezes the effective plan identity and
closes the finding after a fresh Replay reaches the affected sequence.

```json
{
  "kind": "timer_plan_fix",
  "group": "runtime-work",
  "assignment_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  "attempt_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
  "finding_id": "sha256:timer-finding-id-from-task",
  "checks": ["Verified the Source primary request and first dependency anchor for the existing SDK checkpoint."]
}
```

### Repeat an intermittent failure

An implementer can submit `replay_retry` after a finished diagnostic attempt
on an independent run key crosses the failure with the same engine, Target
image, and timer plan. Include `group`, `assignment_id`, the failed
`attempt_id`, `diagnostic_run_key`, `diagnostic_attempt_id`, and `checks`.
The coordinator submits the receipt and reads `status`. Replay keeps the
formal verification pending until an attempt on the canonical Target crosses
the failed sequence. The formal retry uses the diagnostic attempt's frozen
timer plan, even if the recording's learned cache has grown since the diagnostic
started.

### Lookahead ownership


The Issue Analyst reads one representative sequence per outstanding exchange
and delivers evidence-backed findings with `be-replay plan --findings FILE`.
Sequences that share an owner can be batched in one file. Omit both `scope`
and `group` and give an unresolved reason when the evidence is insufficient.
Accepting ownership assigns the linked sequences for implementer confirmation.

```sh
be-replay sequences --task-id TASK --limit 100
be-replay sequences --task-id TASK --after-seq LAST_SEQ --limit 100
```

```json
{
  "task_id": "lookahead-task-id-from-status",
  "agent_handle": "agent-a1b2c3",
  "lookahead": [
    {
      "sequences_file": "report-dependencies.txt",
      "scope": "api:/reports/*",
      "group": "reports",
      "evidence": "The recorded request and Source handler call path identify the report store reads."
    },
    {
      "sequences_file": "unresolved.txt",
      "evidence": "The dependency has no recorded owner and the Source has two possible callers."
    }
  ]
}
```

### Implementer handoffs

Each active group gets one reservation. Different jobs and APIs can share a
group. When the runtime has fewer than 16 implementer slots, add
`--max-implementers N` to the plan submission for the slots it can run.
The flag accepts 1 to 16 and defaults to 16. Use
`status --with-assignments` for each group's `assignment_id`, `base_commit`,
and items, including their scopes, sequence counts, and applicable API work.
Resolve the reserved `worktree` against the canonical Target root. It uses
`.traffic-e2e/local/rewrite-worktrees/api-implementer-<n>`. Reuse the worker
and worktree when the engine adds items to the same group. Different recordings
can use the same slot. A recording switch restores that recording's own
assignment IDs and paths.

`sequences --assignment-id UUID` prints assigned sequences in increasing order,
one per line. Add `--scope 'api:/reports/*'` for just that scope. Assignment
and task queries both support an exclusive `--after-seq` and optional `--limit`.
Redirect output to a file when handling a large assignment. Lookahead uses
one `api:/case/pattern` scope across methods. Each `api_cases` row retains
the actual HTTP method and selected request.

Keep the first `task TASK_ID` result for its guide and evidence. For large
assignments, run each `task.next_cases` argument array with `be-replay`
until absent. Subsequent pages contain the assignment identity and Case
rows. Each page has at most 32 rows and 256 associated finding sequences.
When a Case spans pages, join its `findings` by `request_seq` in
`finding_offset` order. Check the total against `finding_count`. Count
distinct requests across pages to match `task.api_case_count`. If the
assignment or pending set changed, restart with the current task query.
Read the individual differences separately via `task.guide.findings` and
its `next` commands. Page reads leave the coordinator action unchanged.

For an implementer dispatch, copy the one-worker receipt from the action.
`task TASK_ID` supplies the reservation and current work.

```json
{
  "kind": "implementers",
  "workers": [
    {
      "group": "cache-refresh",
      "assignment_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      "agent_handle": "agent-a1b2c3",
      "state": "started"
    }
  ]
}
```

At `check_agent`, query the named handle in the runtime. Submit the same
receipt with `state: running` for each active implementer. Running reports
expire after one hour. Report `state: exited` when a query confirms the worker
stopped before delivering, then register the replacement or resumed worker
on the same assignment. After a recording switch, check the agent runtime
before reusing the slot and registering its handle for the selected recording.
If API groups are still queued because all slots are in use, register completed deliveries to open slots.
The first Replay requires complete deliveries and integration of any fixes.
Run when `status` returns `advance_required`.

### Claim unassigned dependencies

Register a `kind: sequence_ownership` receipt with `be-replay report --file FILE` when an
active API implementer can use Source evidence to connect unassigned
dependencies to an assigned API. Use an assigned primary request as the
anchor and provide the subsequent dependency admission sequences in the file.
Accepted claims assign those sequences to the implementer. Submit the
confirmation or repair for those sequences in the same assignment.

```json
{
  "kind": "sequence_ownership",
  "group": "reports",
  "assignment_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
  "scope": "api:/reports/*",
  "request_seq": 88,
  "sequences_file": "claimed-dependencies.txt",
  "evidence": "Source report handler at src/reports/handler.rs calls the store query recorded at these admissions."
}
```

An assignment is the group's current work reservation. For an omitted dependency
of the same assigned API request, send another `sequence_ownership` receipt.
If the group finished, its completed assignment can identify the supplement.
The engine assigns the new work and dispatches a fresh reservation or notifies
the active worker. Use the active assignment ID for subsequent deliveries.

For disputed lookahead ownership, the original group submits
`kind: ownership_dispute` with its `assignment_id`, `group`, current
`attempt_id`, dependency request `sequences_file` and Source `evidence`.
The analyst receives the reopened requests with their linked frames. Prior
confirmations for those exchanges are reopened together. A gap reported by
the disputed owner is withdrawn for those exchanges.

### Confirm assigned Cases

Use the same sequence receipts for initial Cases and subsequent failure work.
Group known findings by Case or process task. Keep concurrent owners separate.
[Source and Target bindings](source-target-integration.md)

Normal Replay waits for every outstanding delivery. An eligible new engine
revision can run once before the outstanding work finishes. Completed
deliveries and outstanding assignments carry forward. When present,
`session.attempts` comes from a persisted counter. Older rounds without the
counter omit the field.

Use `task TASK_ID` and its [Case pages](#implementer-handoffs) to see the
scopes and `sequences --assignment-id ID`
to expand them into the original Source sequence list. Use
`sequences --case-pattern PATTERN --after-seq SEQUENCE` to inspect the first
matching Case independently, or `--case-request-seq REQUEST` to query an
exact Case. The normal assignment query already has the recording and
selected Cases. It needs no request sequence from the worker.

Verify each Case through its response and all recorded Case dependencies,
including events after the failed sequence. Submit the actual confirmed
sequences and the corresponding fix commits, explicit rule proposals, or
recording-local dependency and task binding changes.

When Source evidence contradicts the assigned owner of the current failed
sequence, submit an `ownership_rejected` receipt with `group`, `assignment_id`,
`attempt_id`, `seq`, and an `evidence` explanation before submitting a repair.
The engine reopens `ownership_required`. Follow that action so the analyst can
return the corrected owner through the regular ownership plan. Pending linked
events follow the corrected owner. Accepted confirmations retain their coverage.

The implementer checks each assigned sequence's linked Source input and output
against its Target implementation and branch. Submit confirmations and fixes
with `be-replay report --file FILE`. Copy the
`group` and `assignment_id` from the handoff, for APIs and jobs alike.
Submit with the original recording selected and its worker handle registered.
A `sequences_file` contains positive Source sequences separated by commas or
newlines. Paths are absolute or relative to the containing JSON. Keep
plan and receipt files in the ignored Target runtime directory or outside the
checkout. [Implementer diagnosis](api-implementer-diagnosis.md#confirm-assigned-events)

When the format matches and the branch is implemented, submit this receipt.
Each file can cover multiple sequences with the same result.

```json
{
  "kind": "confirmed",
  "group": "reports",
  "assignment_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
  "sequences_file": "reports-confirmed.txt",
  "format": "matches"
}
```

### Submit implementation outcomes

Implement the required changes and submit the commits and exact sequences
using `be-replay report --file /absolute/fixes.json`. Run focused tests for
the changes and include their results in `checks`. Review checks, standalone
builds, and Clippy are prohibited for implementers. Fixes, reviews, and engine
gaps also accept the inline `sequences` array.
[Rule contract](rule-policy.md) · [Startup inputs](coordinator-startup-inputs.md)

```json
{
  "kind": "fixes",
  "fixes": [
    {
      "group": "cache-refresh",
      "assignment_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      "commit": "1111111111111111111111111111111111111111",
      "sequences_file": "cache-refresh-fix.txt",
      "checks": ["cache refresh regression passed"]
    }
  ]
}
```

For initial Cases, verify route, handler and dependencies with focused tests.
Submit `confirmed` for matching sequences and `fixes` for repaired sequences.
Cover all members before or together with the primary request. A worker
registration or route-only review leaves the Case pending.

Submit an engine gap when no actionable Target repair, recording plan
adjustment, or verification remains and the evidence requires a change to the
engine. Include the required engine behavior and route it to the engine owner.
The affected sequence stays open.

```json
{
  "kind": "engine_gap",
  "group": "cache-refresh",
  "assignment_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  "sequences_file": "cache-refresh-engine-gap.txt",
  "evidence": "Source seq 42 and the Target observation establish that an unsupported engine operation rejected the request before comparison."
}
```

Register an explicit policy change with `be-replay rule plan --file FILE`
when evidence shows that Replay needs it. If a sequence needs both an explicit
rule and a code fix, register the plan before submitting the fix receipt.
[Rule plan format](api-implementer-rule-diagnosis.md#submit-a-rule-plan)

### Integrate the candidate

When every required sequence in the batch has a confirmation or accepted
repair and the batch has ready changes, the engine requests
`integration_required`. Use
`status --with-assignments` for the ready fixes and rule plans. The code
integrator merges all required fixes onto the canonical base and
applies all required rule plans in the integration worktree. Deliver
a clean integration immediately. If the merge conflicts, resolve the
conflicts and run only tests directly related to the resolution. Review
checks, standalone builds, and Clippy are prohibited for integrators. Independent groups can
continue working. On delivery, publish the exact candidate to the canonical
branch and submit it with
`be-replay report --file /absolute/candidate.json` for the registered task,
agent handle, and integration task attempt ID. The candidate's `commit` is
the canonical branch's current `HEAD`, and `included_fixes` contains the
delivered commit SHAs. `included_rule_plans` contains the applied plan IDs.
Omit `checks` after a clean merge. Include related test results in `checks`
when resolving conflicts. [Rule application](code-integrator.md#apply-selected-rule-plans)

```json
{
  "kind": "candidate",
  "task_id": "integration-task-id-from-status",
  "agent_handle": "agent-g7h8i9",
  "attempt_id": "11111111-1111-4111-8111-111111111111",
  "commit": "2222222222222222222222222222222222222222",
  "included_fixes": ["1111111111111111111111111111111111111111"],
  "included_rule_plans": ["sha256:3333333333333333333333333333333333333333333333333333333333333333"]
}
```

Include all required fixes and applied plans. Copy `attempt_id` from the
integration task even before the first run. Eligible gaps from an older
engine are verified by the next Replay.
Follow `advance_required` to run the same complete recording against the
published candidate. Follow `setup_required` for execution blockers and
`engine_update_required` for engine updates, then refresh `status`.

A full pass verifies the candidate. The engine dispatches pre-final checks to the code integrator
once those obligations pass. If the integrator updates the candidate, Replay
verifies that revision before the progress commit. The `run --wait`
result reports `session.passed` and requires the complete event sequence and
strict finalization. Its `apis` field shows recorded and
verified primary exchanges. A response end or recorded cancellation completes
an exchange. Readiness probes contribute only to event verification. A passing
session with recorded API exchanges contributes once per sealed run ID to
`.traffic-e2e/progress.yaml`, preserving existing history. A repeat pass or
a session with no API traffic can have `progress_published: false`. Handle
any reported progress publication error in the final report.

[Engine session reference](../../../../../docs/session-regression.md)
