# API Implementer Diagnosis

Start from the assigned scope, recording ID, expected sequence, and Target
attempt. Inspect the exact Source event, dependency admission, and
authenticated Target observation when available. Use the earlier events for
startup, background work, and concurrent inputs that affect this event. Later
Source events provide context for investigation and receive verification credit
when a Replay reaches them. See [evidence queries](session-regression.md#diagnose-the-first-failure).

## Diagnose the failure

If an HTTP dependency reports `missing Case ID metadata`, inspect the reported
Source seq and the HTTP method and path. Check the request's `BrzCtx` at the
route and task boundaries and the `RequestHttp` binding at the send site.
Missing metadata on a sealed Source dependency requires a fresh recording.
[Missing HTTP Case ID](../../../../../docs/session-regression.md#missing-http-case-id)

| Evidence | Reference |
| --- | --- |
| Dependency mismatch, missing traffic, or protocol compatibility | [Dependency diagnosis](api-implementer-dependency-diagnosis.md) |
| Startup, local cache, rejected egress, or incomplete Replay | [Runtime diagnosis](api-implementer-runtime-diagnosis.md) |
| Generated time, ID, or token | [Rule diagnosis](api-implementer-rule-diagnosis.md) |

An observed rejection may interrupt a response and prevent later dependency
calls. Trace the earliest event that explains the failure. For a response
status mismatch, start with authentication, preconditions, configuration, and
error mapping. Trace the response body through its construction, application
state or cache, and the dependency behind it. Distinguish JSON null, absent
fields, unavailable payloads, and non-JSON responses. For ordering differences,
see [Set and map iteration](#set-and-map-iteration).

If required data is unavailable, give the coordinator the precise missing
observation and the Source code that needs it. For a known engine gap, include
the unsupported behavior, exact evidence, and change required. Keep Target
behavior compatible with production.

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

## Look ahead from a recorded request

Lookahead API items use `api:/case/pattern` across HTTP methods. Read the
assigned sequence list for that scope, then locate the first matching primary
request inside the supplied window. Run the queries against the canonical Target.

```sh
be-replay sequences --assignment-id UUID --scope 'api:/reports/*'
be-replay apis --case-pattern '/reports/*' --from-seq FROM --through-seq THROUGH
```

The lookup returns the actual `method`, `request_seq`, and `exchange` for
Source evidence. Query again with the same bounds and `--after-seq` set to
`next_after_sequence` until `request` is `null`. Use the `exchange` and exact
event references to read its primary response. Inspect each dependency by its
admission sequence. When explicit request links or the Source call path prove
that an unassigned dependency belongs to your API scope, return a claim with
the in-window primary request anchor and evidence. Send links to requests
before the window to the coordinator for the analyst's ownership finding.
[Claim format](session-regression.md#claim-window-dependencies)

Sequence proximity alone cannot establish an owner. After the engine
accepts ownership, confirm the assigned events. Replay verifies the
sequences when a later attempt reaches them.

## Confirm assigned events

Check each assigned window sequence against its recorded input and output.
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
