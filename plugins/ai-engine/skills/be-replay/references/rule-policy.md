# Rule Evidence Contract

The policy at `project.policy` uses `traffic-policy/v3`. Rule work covers time,
IDs, and token values. When implementing a rule, establish Source generation
or validation, the exact value location, and the required relationship. Preserve
other fields, physical resource identity, and the finite sequence of exchanges. See
[rule diagnosis](api-implementer-rule-diagnosis.md).

## Start with automatic comparison

When reviewing a sequence, check the Source value and its codec before
authoring a path rule. Replay recognizes standard text timestamps, including
RFC3339 and AMZ Date. An integer is an epoch candidate when exactly one of
seconds, milliseconds, microseconds or nanoseconds places it within 90 days
of its Source event. Relative timestamp comparisons retain the existing
elapsed-time allowance and two seconds of clock tolerance. To adjust the
recognition window, set `time.epoch_window_days` in the project policy.

```yaml
time:
  epoch_window_days: 120
```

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

The Replay report's `policy_inference` points to a bounded local JSON file with
the inferred rule, codec, path, and a sample sequence when available. The
coordinator receives the new entries for review at the first mismatch or
after a full pass. The analyst uses each sample sequence to inspect Source and
available Target evidence. Review each difference for a generated value or a
fixed business value. After approval, the engine writes the reviewed
descriptors to `.traffic-e2e/policy-reviewed.yaml` and requests a Git commit.
The coordinator reuses the recorded approvals across attempts. Run evidence
stays local.
[Strategy review workflow](session-regression.md#review-automatic-strategies)

Use `{kind: exact}` in the checked-in `policy.yaml` for any path that must
remain equal and submit the correction through `plan` and `apply`. Use an
explicit declaration for cross-position translation or a custom signature.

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
