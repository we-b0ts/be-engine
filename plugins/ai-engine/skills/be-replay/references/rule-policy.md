# Rule Evidence Contract

## Default comparison

Trace differences to [inputs and their owner](generated-inputs.md) before
considering policy. Ordinary values are exact at the decoded position.
A UUID-shaped string, similar Redis key prefix, matching route shape or
timestamp-looking number provides no evidence that a difference is safe.

- JSON compares fields by name, arrays in order and leaves by type and
  value. In managed HTTP responses the engine retains [optional field
  findings](session-regression.md) for later repair. These still need fixes.
- Protobuf uses the registered typed paths. Keep repeated positions,
  unknown fields and unselected wire content. Do not guess a schema.
- Check exact SQL arguments, physical Redis keys, command order and HTTP
  resource identity. Preserve the complete Case or named task association.
- Generated inputs are replayed before computation. Fix serialization,
  unit conversion, key construction or branching when the inputs agree.
  A missing sample needs a new capture. A reviewed strategy cannot supply it.

## Exceptional contracts

Use explicit traffic-policy/v3 declarations for proven independent protocol
requirements such as schema bindings. Check startup key references and
[signature verification](../../../../../docs/signature-profiles.md) when
required. Never substitute a relaxed ID, time or signature comparison for a
missing draw. Keep policy review evidence local until the engine requests it.
[Strategy review workflow](session-regression.md#review-automatic-strategies)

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
