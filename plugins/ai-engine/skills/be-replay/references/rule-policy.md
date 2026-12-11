# Rule Evidence Contract

The policy at `project.policy` uses `traffic-policy/v3`. Rule work covers time,
IDs, and token values. When implementing a rule, establish Source generation
or validation, the exact value location, and the required relationship. Preserve
other fields, physical resource identity, and the finite sequence of exchanges. See
[rule diagnosis](api-implementer-rule-diagnosis.md).

## Start with automatic comparison

When reviewing a sequence, check the Source value and its codec before
authoring a path rule. Replay recognizes RFC3339, AMZ Date, ISO 8601 without a
zone, SQL datetime, and calendar dates. An integer is an epoch candidate when
exactly one of seconds, milliseconds, microseconds or nanoseconds places it
within 90 days of its Source event. Fractional Unix seconds use the same
window. Relative timestamp comparisons retain the existing elapsed-time
allowance and two seconds of clock tolerance. Successful standard time
comparisons pass automatically. Set `time.epoch_window_days` in the project
policy to adjust the recognition window.
MySQL request literals use the shared scalar and document codecs. Known
timestamps preserve their offset to the request clock with a two-second
tolerance. A date-only value has one day of tolerance at calendar precision.

When a timestamp mismatch reports the Source and Target observation offsets,
trace which event produced each value and what influences their difference.
For a field whose instant can vary, propose the explicit `dynamic_timestamp`
policy and choose whether to set `max_difference_ms` from the business context.
[Dynamic timestamp policy](../../../../../docs/time-policy.md#dynamic-timestamps)

MySQL can read back a matched Target assignment when the recorded result
contains the same physical row, column and Source value. A single-row UPDATE
can supply the row key from its equality predicates. For a known unique key,
including a composite key, declare it once on the physical table pattern.
Single-row INSERT can use that declaration when all key values are explicit.
For example, `mysql.tables.items: {pattern: items, row_key: [tenant, number]}`
identifies two columns together. Independent connections see the Target value
after commit. The writer can read its own pending values before commit.

```yaml
time:
  epoch_window_days: 120
```

For managed HTTP responses, a recognized DOCX can infer the standard creation
timestamp from `docProps/core.xml#dcterms:created`. Review that time as a
separate strategy. Other document content remains exact.

Once explicit rules, time and recognized signatures have been checked, Replay
records the correspondence for other aligned scalar values, including the
first observation. JSON uses a concrete JSON Pointer. Typed Protobuf uses
wire field numbers and repeated-element indexes. MySQL and Redis supply their
native value positions. Within a Session at a given position, the same Source
value must always map to the same Target value. Collection size, field
presence and opaque wire content remain exact. Preserve Source collection
order in Target code using `brz-collections`. [Target collection rules](target-code-rules.md)

Registered JWT keys participate in automatic comparison across authorization
headers, query values, Location URLs and supported decoded values. Use a
startup key reference for each trusted key, and allow SigV4's built-in
comparison to handle standard requests and presigned URLs.

On unequal HTTP(S) strings, Replay can compare query values inside an aligned
URL. Standard times use the same Source observation window. ID differences
retain the enclosing field pointer and the query member for review. A
presigned SigV4 URL uses the signing algorithm and query parameters to
identify the signature group. Replay compares the stable URL components,
credential scope, signing time and signature shape together. A successful
SigV4 comparison and a valid `x-amz-date` comparison pass automatically.

The Replay report's `policy_inference` points to a bounded local JSON file with
the inferred rule, codec, path, and a sample sequence when available. The
coordinator receives the new entries for review at the first mismatch or
after a full pass. The analyst uses each sample sequence to inspect Source and
available Target evidence. Approve legitimate dynamic values. Describe fixed
value mismatches as Target defects or engine gaps with supporting evidence.
After approval, the engine writes the reviewed
descriptors to `.traffic-e2e/policy-reviewed.yaml` and requests a Git commit.
The coordinator reuses the recorded approvals across attempts. Open findings
stay with the recording's round and are verified against a fresh Replay after
the repair or engine update. Run evidence stays local.
[Strategy review workflow](session-regression.md#review-automatic-strategies)

Use `{kind: exact}` in the checked-in `policy.yaml` for any path that must
remain equal and submit the correction through `plan` and `apply`. Use an
explicit declaration for cross-position translation or a custom signature.

For a string that needs a format constraint, including a complete URL, use
`kind: identity` with a whole-value regular expression in `patterns`. A list
can describe alternative forms. Only add a named capture when its matched
substring needs to participate in another ID correspondence. For example:

```yaml
json:
  fields:
    /url:
      kind: identity
      patterns: ['wss://example\.test/sessions/(?P<session_id>[^/?]+)']
```

Replay selects the expression from the Source value, applies the same
expression to the Target value and observes the complete ID and its named
captures. Source values outside those forms use ordinary value comparison.
Signature-specific verification and renewal use their signing profiles.

An API response can declare an opaque output ID at a JSON Pointer or a
header. Use this when the Target validates the meaning of the output and
Replay only needs its whole-value correspondence. For example:

```yaml
api:
  GET /downloads/*:
    response:
      json:
        /downloadUrl: {kind: identity}
      headers:
        location: {kind: identity}
```

These positions compare the selected response values as complete strings,
including strings that contain a signed token. Incoming request renewal
uses the separate request signing declaration. During review, check the
Target's generation and use of the output ID.

The implementer uses the assigned sequences and [evidence queries](session-regression.md#diagnose-the-first-failure)
to read the Source event, dependency admission, and authenticated Target
observation when available. Trace the assigned event's dynamic value to its
Source generator or validator.

The implementer confirms the exact selector and supported value relationship,
then delivers an additive policy proposal, a sequence file, and focused test
results. The engine validates the proposal with `be-replay rule plan`. The
integrator uses `be-replay rule apply` for the selected plans, and the
coordinator verifies the candidate with a complete `run` of the same sealed
recording. [Plan format](api-implementer-rule-diagnosis.md#submit-a-rule-plan) · [Coordinator rule actions](coordinator-rule-actions.md)
