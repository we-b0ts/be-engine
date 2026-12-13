# API Implementer Diagnosis

## Diagnose the failure

Read `task.api_cases` and the assigned sequence list first. For an initial
Case, trace the route through its final dependency and test it. After a stop,
match your assigned findings to `failure.seq`, `response_repairs` or
`http_header_repairs`. The first failure in the report can belong to another group.

1. **What is missing?** Run the command arrays in `failure.queries` with
   `be-replay`. `event` describes the expected event. `dependency` retrieves
   its admission. A response write or delivery receipt can block after the
   request already matched. Inspect `expected.kind` before looking for new I/O.
2. **What arrived?** For a blocked request, compare `request_context.source`
   with `arrivals`. Bare status shows up to two, task and expanded status up
   to eight. `total` counts live and rejected requests at first failure.
   `same_endpoint` counts protocol and destination matches. Use `target` and
   `other_targets` for retained payloads. A pending witness can be unrelated.
   A `later` query identifies a later exact Source match when available.
3. **Where did behavior first diverge?** Pick one row below. Follow the Case
   through its remaining seqs and fix related branches together. Distinguish
   code review and focused tests from a subsequent verified Replay.

| Signal | Check first | Typical action |
| --- | --- | --- |
| Missing Case ID or `missing_metadata` | Did a shared client bypass the request binding? Did work cross a task or thread boundary? | Repair SDK binding at the first lost context. An HTTP rejection before admission can appear only in `reason`. |
| `different_scope` or `task_binding_mismatch` | Compare Case vs process scope and full worker path. Identical commands can belong to concurrent workers. | Check spawn and reconnect registration. Correct proven old Source attribution separately. |
| No pending request for this service | Check the last successful dependency and the branch that should issue the next call. Look for an earlier rejection, cache hit, cancelled timer or missing background job. | Implement the branch or restore the missing observation. An empty snapshot alone cannot prove a request was never sent. |
| Same endpoint, compatible owner | Compare method or command, transaction predecessor and payload. A Redis SET waiting for a GET can be a later operation. | Trace the skipped read first. For ORM refresh, compare the full commit → reread → next write sequence before adding a rollback. |
| Same structure, different values | Trace an ID from its producer to Redis JSON and HTTP form, or trace an expiry to its original write. | Preserve ID consistency across fields. Use evidence for a time or TTL policy. Keep business results exact. |
| Timeout, response difference or deferred finding | Check the last advancing seq, earlier waits, response headers, body and work after response. | Repair the earliest causal difference. Keep the original deadline while tracing the wait. |

`compatible` covers owner checks only. `unknown` and absent evidence leave
ownership open. Use [Source events and Target bindings](source-target-integration.md)
for concrete changes. Return [sequence receipts](api-implementer-delivery.md)
with the cause, proof, tested fix or remaining evidence gap.

| Evidence | Reference |
| --- | --- |
| Dependency mismatch, missing traffic, or protocol compatibility | [Dependency diagnosis](api-implementer-dependency-diagnosis.md) |
| Startup, local cache, rejected egress, or incomplete Replay | [Runtime diagnosis](api-implementer-runtime-diagnosis.md) |
| Generated time, ID, or token | [Rule diagnosis](api-implementer-rule-diagnosis.md) |

For a status mismatch, start with authentication, preconditions and error
mapping. For a body mismatch, distinguish JSON null, absent fields, missing
payloads and non-JSON responses. Trace the value to the dependency or cache
that supplied it. Report missing evidence with the Source call site.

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
3. Check whether a generated ID, timestamp, or similar value needs a rule.
   Use the existing rule when it covers the behavior. Prepare a rule plan
   for a new Source-proven relationship.

For a Redis `PUBLISH` JSON request, submit reusable matching rules in
`request_matching` with the `confirmed` receipt. Each entry names an example
`seq` in the receipt and a `policy` that selects the channel and stable JSON
discriminators. List only the ID and time fields whose relationships are known.
The engine compares the remaining fields exactly before claiming a request.
The reviewed policy applies to the same request across recordings.
[Receipt fields](../../../../../docs/session-regression.md#reviewed-request-matching)

For an outgoing HTTP query parameter that selects a business result, compare
the recorded and live requests at that parameter and check which response each
request received. Use an `http_query` policy in the same receipt to keep the
named parameters exact for the selected host, port, method, and path.

When a Redis PUBLISH includes a SigV4 URL and a separate expiry timestamp,
compare the expiry to the URL's own signing time and lifetime. Use a
`redis_sigv4_expiry` policy with the observed message selector and sibling
fields in the confirmation receipt.

Batch sequences that share the same implementation, input/output shape,
and outcome in one sequence file. Include every sequence the result covers.
[Implementation delivery](api-implementer-delivery.md) · [Rule diagnosis](api-implementer-rule-diagnosis.md)

## Rule Discovery From Source Diagnosis

Trace a suspected dynamic value to the Source generator or validator. Confirm
the exact field or argument, observed sequences, and supported value
relationship. See [rule diagnosis](api-implementer-rule-diagnosis.md).

Deliver the exact repair commit or rule proposal and assignment-specific test results.
[Implementation delivery](api-implementer-delivery.md)
