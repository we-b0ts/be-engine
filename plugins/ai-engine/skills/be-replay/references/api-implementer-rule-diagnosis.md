# Rule Diagnosis

Replay evaluates automatic comparison for time, ID and token values. Use this
guide when evidence calls for an explicit policy change. Trace Source and
Target behavior to establish the exact value location, the Source file and
symbol, and the relationship the comparison must preserve. Use the
[shared rule evidence contract](rule-policy.md).

For a difference caused by a collection's iteration order, follow the Target
implementation guidance in [Set and map iteration](api-implementer-diagnosis.md#set-and-map-iteration).

## Source Event Session

Start at the assigned sequence. For dependency evidence, inspect the recorded
request and result by admission sequence and use the report-bound Target
observation when available. Inspect related sequences to establish where the
value came from and where it is reused. See [session workflow](session-regression.md).

| Rule | Diagnosis and supported placement |
| --- | --- |
| Time | Check the standard text grammar or the numeric epoch window, which defaults to 90 days and can be set with `time.epoch_window_days`. Use `kind: time` for a Source-proven exception or required delivery translation. Prove the encoding, clock and relative offset. For a copied input, trace the original read and subsequent write. |
| ID | Check the codec path and prior correspondences at that position. Use `kind: exact` for a fixed business value. Declare `kind: identity` to link values across positions or translate a delivered input. |
| Token | Register a trusted startup key under `signatures` for standard JWT comparison. Use an exact API position for inbound re-signing or extra response checks. Prove any required signed claim relationship, lifetime and key provenance. Return a startup key reference. See [signature profiles](../../../../../docs/signature-profiles.md). |

Replay infers changes in the first Redis key at a common delimited prefix
or suffix. If evidence requires a cross-position link, declare a Redis key
slot with one bounded wildcard under `redis.keys`. For `vnc_session:vnc-xxx`,
the wildcard extracts the complete `vnc-xxx` ID. An explicit identity
declaration can link Redis JSON values and primary decoded responses that
carry the same complete typed value.
The mapping lasts for one Replay Session and commits after a complete match.
If the Redis key and JSON start with the same Source ID, they must agree on the
Target ID. Distinct Source IDs must map to distinct Target IDs.

```yaml
redis:
  keys:
    'vnc_session:*':
      key_format: {kind: identity}
```

Top-level `kind` and `formats` on a Redis key entry govern its scalar stored
value. Use `key_format` for the physical key itself.

Redis script ARGV positions can use built-in time recognition. To override one
timestamp, select the exact key, script SHA-256 and ARGV position under
`redis.keys.<exact-key>.commands`. The first ARGV position is 3 for a
single-key invocation because indexing starts at the script text.

Managed Replay automatically compares recognized outbound `AWS4-HMAC-SHA256`
headers when `Authorization` differs from the recording. The bucket-location
and `HEAD` requests on the Wegent S3 endpoint can use this built-in comparison
with an empty list of SigV4 declarations. An explicit `aws_sigv4` declaration
restricts comparison to its recorded host and port.

```yaml
format: traffic-policy/v3
http:
  requests:
    - host: s3.hj4.1.intra.weibo.com:9100
      authorization: {kind: aws_sigv4}
```

Replay compares each request's method, path and query against the recording.
For SigV4 comparison it checks each signature's format and the agreement between its
Credential date and `x-amz-date`, then compares the remaining Credential scope
and `SignedHeaders` between executions. Outbound `x-amz-date` is a built-in
request-relative time comparison, including when a request carries only the
date header.

Check that the live runtime binds the proposed format at the observed carrier.
JSON paths are root-relative to the recognized document. Session Replay compares
primary SSE and NDJSON body parts as bytes.

## Submit a rule plan

Write the smallest additive `traffic-policy/v3` fragment that describes the
proven relationship. Supply local `proof` where the declaration requires it.
The plan preserves the Source revision, time defaults, capture scope, and
other declarations. An API-specific policy selector still uses the actual
method when its schema requires it. [Traffic Policy](../../../../../docs/replay-policy.md)

For a numeric field with a proven business value that resembles a recent
epoch, `rule.yaml` can pin strict comparison.

```yaml
format: traffic-policy/v3
json:
  fields:
    /report/version: {kind: exact}
```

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
