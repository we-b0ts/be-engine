# Rule Diagnosis

Start with [generated inputs and the first divergence](generated-inputs.md).
Check the exact location, producer and owner. Use this guide for a separate
Source-proven protocol contract. [Evidence contract](rule-policy.md)

For a difference caused by a collection's iteration order, follow the Target
implementation guidance in [Set and map iteration](api-implementer-diagnosis.md#set-and-map-iteration).

## Source Event Session

Start at the assigned sequence. For dependency evidence, inspect the recorded
request and result by admission sequence and use the report-bound Target
observation when available. Inspect related sequences to establish where the
value came from and where it is reused. See [session workflow](session-regression.md).

For clocks and IDs, verify the draw, its occurrence and how it is reused.
A Redis EVAL timestamp may be derived from the same read as the following
deadline. Recompute both. Verify signing times at the signer and keep the
ordinary method, URI, body, scope, TTL and signature checks. Never copy the
result token to simulate a successful verification.

Check that the live runtime binds the proposed format at the observed carrier.
JSON paths are root-relative to the recognized document. Session Replay compares
primary SSE and NDJSON body parts as bytes.

## Submit a rule plan

Write the smallest additive `traffic-policy/v3` fragment that describes the
proven relationship. Supply local `proof` where the declaration requires it.
The plan preserves the Source revision, time defaults, capture scope, and
other declarations. An API-specific policy selector still uses the actual
method when its schema requires it. [Traffic Policy](../../../../../docs/replay-policy.md)

An explicit exact declaration can constrain a position otherwise covered by
a broader authored rule. Review the complete effective policy first.

Supply `plan.json`, its proposal, and the exact sequences file to the
coordinator for `be-replay rule plan --file /absolute/plan.json`. File paths
can be absolute or relative to `plan.json`. The engine registers the plan
against the active assignment and current failed Replay attempt.

```json
{
  "group": "reports",
  "assignment_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
  "sequences_file": "rule-sequences.txt",
  "proposal_file": "rule.yaml",
  "source_evidence": {
    "source": "src/reports/serializer.rs#map_report",
    "fact": "map_report writes a fixed version from the stored report schema."
  },
  "checks": ["assigned report version regression passed"]
}
```

The code integrator applies selected plans together. The coordinator verifies
the integrated policy with a fresh full session. [Integration workflow](code-integrator.md)
