# API Implementer Diagnosis

## Diagnose the failure

Keep the first page of `be-replay task TASK_ID` for its guide. Read
`task.api_cases` and run each `task.next_cases` array with `be-replay`.
Join slices for the same `request_seq`. Check the distinct request count
against `task.api_case_count` when present. Use `task.guide.sequences`
for the full assignment, including work outside HTTP Cases.

For an initial Case, trace the route through its final dependency and test
it. After a stop, read `task.guide.findings` when present and follow its
[pages and evidence queries](session-regression.md#read-failed-assertions).
Group your assigned differences by their earliest shared cause. The blocking
`failure.seq` can belong to another group. A `first_finding` sequence was
already reached. Trace the reported assertion there.

If `failure.generated_context` is present, follow the
[input owner and occurrence](generated-inputs.md#diagnose-the-first-divergence)
first. Run `task.guide.inputs` for your assigned draws. If absent, check
the owner before following `failure.queries.inputs` for the wider failure.
`failure.queries.event` still shows the actual blocked traffic event.
At exit inspect all `unconsumed` sites in your assignment. Otherwise the
neighboring sites are context for tracing the failed call.

1. **What is missing?** Run the command arrays in `failure.queries` with
   `be-replay`. `event` describes the expected event. `dependency` retrieves
   its admission. A response write or delivery receipt can block after the
   request already matched. Inspect `expected.kind` before looking for new I/O.
2. **What arrived?** For a blocked request, compare `request_context.source`
   with `arrivals`. Bare status shows up to two, task and expanded status up
   to eight. `total` counts live and rejected requests at first failure.
   `same_endpoint` counts protocol and destination matches. Use `target` and
   `other_targets` for retained payloads. A pending witness can be unrelated.
   Samples prioritize the primary witness and rejected request, then the
   same endpoint and compatible owner. Sample order is not execution order.
   A `later` query identifies a later exact Source match when available.
   Check it before attributing a pending observation to this Case. Read
   `rejection: command` as a command rejected before normal matching and
   `rejection: session_step` as incompatible transaction state.
   On each row `comparison` records the unsuccessful comparison against
   this Source exchange. `byte_changes` shows other projected positions to
   inspect, including differences allowed by normalization or ID mapping.
   Indices start at zero. A `limited` flag calls for inspecting the private
   observation. Missing positions leave the cause open.
   For example, when comparison stopped at Redis argument 0 and bytes
   differ at 0 and 1, trace both producers. Only the first comparison ran.
3. **Where did behavior first diverge?** Pick one row below. For JSON,
   collect every reported pointer per response. Group related differences
   across the assignment before editing. A missing filter can explain the
   array length, count and pagination fields together. Check order before
   comparing array indices. Trace shared producers, sibling fields and any
   work after the response. At a `response_limit` inspect the rest manually.
   Fix related branches together. Distinguish code review and focused tests
   from a subsequent verified Replay.

| Signal | Check first | Typical action |
| --- | --- | --- |
| Missing Case ID or `missing_metadata` | Did a shared client bypass the request binding? Did work cross a task or thread boundary? | Repair SDK binding at the first lost context. An HTTP rejection before admission can appear only in `reason`. |
| `different_scope` or `task_binding_mismatch` | Compare Case vs process scope and full worker path. Identical commands can belong to concurrent workers. | Check spawn and reconnect registration. Correct proven old Source attribution separately. |
| No pending request for this service | Check the last successful dependency and the branch that should issue the next call. Look for an earlier rejection, cache hit, cancelled timer or missing background job. | Implement the branch or restore the missing observation. An empty snapshot alone cannot prove a request was never sent. |
| Same endpoint, compatible owner | Compare method or command, transaction predecessor and payload. A Redis SET waiting for a GET can be a later operation. | Trace the skipped read first. For ORM refresh, compare the full commit → reread → next write sequence before adding a rollback. |
| `rejection: command` or `session_step` | Compare the client operation, transaction start and previous exchange on the same connection. | Fix prepared versus text mode or the first lost transaction boundary. |
| Same structure, different values | Trace an ID from its producer to Redis JSON and HTTP form, or trace an expiry to its original write. | Check the generated input and reuse. Recompute TTL from the original clock and expiry. Keep business results exact. |
| Timeout, response difference or deferred finding | Check the last advancing seq, earlier waits, response headers, body and work after response. | Repair the earliest causal difference. Keep the original deadline while tracing the wait. |

`compatible` covers owner checks only. `unknown` and absent evidence leave
ownership open. Use [Source events and Target bindings](source-target-integration.md)
for concrete changes. Return [sequence receipts](api-implementer-delivery.md)
with the cause, proof, tested fix or remaining evidence gap.

| Evidence | Reference |
| --- | --- |
| Dependency mismatch, missing traffic, or protocol compatibility | [Dependency diagnosis](api-implementer-dependency-diagnosis.md) |
| Startup, local cache, rejected egress, or incomplete Replay | [Runtime diagnosis](api-implementer-runtime-diagnosis.md) |
| Generated time, ID, or token | [Generated inputs](generated-inputs.md) |

For a primary blocker, check `failure.response_context.differences` together
before fixing the first field. `count` includes any additional locations beyond
the eight shown. A missing pointer can mean the path exceeded the display
bound. For a status mismatch, start with authentication, preconditions and error
mapping. For a body mismatch, distinguish JSON null, absent fields, missing
payloads and non-JSON responses. Trace the value to the dependency or cache
that supplied it. Report missing evidence with the Source call site.

Read `failure.response_context.body_codec` when present. For `body_decode_failed`,
trace Target serialization against the selected Source layout. For
`body_envelope_mismatch`, check the outer wrapper first, for example raw
Protobuf versus Simple `byte[]`. A status failure at the response head may
stop the timeline before body events arrive. Only report differences actually
observed. If the recorded Source cannot decode, identify the recording,
selected layout and Source writer for the coordinator before editing Target.

## Choose the repair and verification scope

Establish the last shared effect, first expected seq, actual arrival or
missing terminal, owner and first divergent producer. Follow the same
operation through the remaining Case or task before requesting a retry.

| Evidence | Repair | Verification |
| --- | --- | --- |
| Source has META, Target has none | Bind the actual client at ingress or worker handoff. Check fallback clients, thread pools and retries. | Reuse the batch. Exercise concurrent owners and confirm the arriving metadata. |
| Target consumes the right input but computes a different result | Fix its branch, serialization, reuse, transaction or cancellation. | Reuse the batch. Check every consumer and related deferred finding. |
| Source omitted a draw or lost a parent | Fix Source for future recordings. Estimate affected occurrences before editing a plan. | [Recover isolated proven inputs](generated-inputs.md#recover-an-omitted-case-input-in-a-sealed-recording) or [correct old ownership](source-target-integration.md#repair-old-ownership-only-with-proof). Otherwise re-record. |
| Both sides agree but delivery stalls | Trace admission, connection predecessors, receipt, timer and cancellation. Prove the missing engine behavior. | Supply a minimal reproducer for `engine_gap`. Reuse intact evidence after the fix. |
| Capture is incomplete or the deployed revision is wrong | [Return to recording](coordinator-recording.md#choose-coverage). | Report diagnostic prefixes or sample checks separately. |

A recording correction restores a proven historical fact. It cannot attach
META to a live Target request. A matching URL or payload alone cannot prove
ownership. For two concurrent uploads, verify which Case initiated each
upload before attributing its parts. For two generated IDs in reverse order,
check the child path, site and occurrence before changing any values.

Return the failing and affected seqs, owner, proof, repair location, tests,
and whether fresh traffic is required. Verify the next run consumes the
corrected event and completes the owner. If the same seq blocks again,
compare the new evidence and effective inputs before repeating a repair.

## Set and map iteration

When two JSON arrays differ, compare the complete typed elements and their
duplicate counts to identify an order-only difference. Trace the sequence back
to the Source producer. Preserve explicit sorting, insertion order, and
duplicate-sensitive lists according to their Source contracts.

Use the required Source-compatible collection in Target. For an ordering
failure, use a focused test with synthetic inputs to verify the sequence
emitted by the normal Target entrypoint. Keep Replay's order checks in place.
Cite the available Source and Target evidence for the compared order in a
gap report.
[Source collection compatibility](target-code-rules.md#source-collection-compatibility)

## Check the selected Case

Run these queries from the canonical Target. Start with the assignment,
then narrow to one Case or look up another example if needed.

```sh
be-replay sequences --assignment-id UUID
be-replay sequences --case-request-seq REQUEST
be-replay sequences --case-pattern '/reports/*' --method GET --after-seq SEQ
```

To inspect a batch, save the assignment once in a private working directory.

```sh
be-replay sequences --assignment-id "$ASSIGNMENT" > assigned.txt
be-replay events --sequences-file assigned.txt --limit 200
```

Repeat the event query with `--after-seq` from `next_after_sequence` until
it is null. Check returned sequences against the assignment. Investigate
missing evidence before confirming a sequence. Keep separate files for
each reviewed outcome. See [timers](target-timers.md#find-a-recorded-wait)
and [scheduled jobs](scheduler.md#identify-the-missing-operation).

Use a proven request link for an [ownership claim](session-regression.md#claim-unassigned-dependencies).
Sequence proximity alone cannot establish an owner.

## Confirm assigned events

Check each assigned sequence against its recorded input and output.
Use `events --seq` for the sequence and `dependency` with the admission
sequence for a linked dependency exchange. Compare against the available
Target observation or the code for the call or handler and the branch
exercised by the event's inputs.

1. Compare request and result formats, including SQL projection and bindings
   or JSON structure and field types where applicable. For a dependency,
   check what Target sends and how it reads the recorded result.
2. Implement a missing call, handler, or branch and correct format
   differences. If Source selects both `a.id` and `b.id` while Target selects
   only `a.id`, add the required projection and test the query.
3. For a changing ID, time, token or derived key, walk back to the first
   [generated input](generated-inputs.md). Compare owner, site, occurrence
   and format. Verify every later use including queued jobs and cleanup.
   Fix a wrong draw or calculation before considering a separate rule.

Batch sequences that share the same implementation, input/output shape,
and outcome in one sequence file. Include every sequence the result covers.
[Implementation delivery](api-implementer-delivery.md) · [Rule diagnosis](api-implementer-rule-diagnosis.md)

## Rule Discovery From Source Diagnosis

Trace a suspected dynamic value to the Source generator or validator. Confirm
the exact field or argument, observed sequences, and supported value
relationship. See [rule diagnosis](api-implementer-rule-diagnosis.md).

Deliver the exact repair commit or rule proposal and assignment-specific test results.
[Implementation delivery](api-implementer-delivery.md)
