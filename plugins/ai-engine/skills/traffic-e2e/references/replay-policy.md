# Unified Traffic Rules

Use one `traffic-policy/v3` policy for acquisition, classification, input
adaptation and all comparisons. Managed project configuration contains:

```yaml
project:
  policy: .traffic-e2e/policy.yaml
```

The path is relative to the target repository root. Initialization creates an
empty policy with endpoint aliases and `rules: []`; it supplies
no project-specific exceptions. Only `traffic-policy/v3` is accepted; former
version-numbered verification documents, v1 and separate Source policies reject.

## Evidence and declarations

For managed rewrites, follow the
[be-replay rule evidence workflow](../../be-replay/references/rule-policy.md).
For standalone traffic-e2e, use the policy named by `project.policy` and
verify changes with genuine Replay. Inspect immutable Source code and the exact
Source and Target observations before proposing a comparison change.

Retained Case discovery summaries can include bounded candidate and location
pages. Interpret counts in the current scan window. Source locations have separate
`location_count` and `summary_omitted` fields. Explicit nonresumable limits remain
under `bounded_analysis.nonresumable_limits`. Missing drafts are not proof of a
missing capability, and supported mechanism hints never supply Source proof.

At the first relevant mismatch, inspect the single global `json.fields` map.
Declare exceptions once per logical pointer. Replay automatically recognizes time,
registered signatures and positional IDs. Use `{kind: exact}` to pin a fixed
business value. Preserve Source collection order in Target using `brz-collections`. JSON payloads
are recognized automatically. Root `mysql` enables native time metadata;
`mysql.tables` declares remaining explicit scalar formats. Redis scalar values
use `redis.keys` patterns across physical databases; JSON objects still use
the single JSON field map. Redis causal and stateful native effects belong under
`redis.rules`, using the same typed rules and Source proofs as other native
effects. A rules-only Redis section does not change scalar permissions. Source clocks resolve
ambiguous numeric epoch units; unresolved units stay exact. Paired nulls are
implicit for time and identity fields. Equal scalars pass exact comparison
without time validation; equal identity scalars still reserve equality anchors.

Declare HTTP header exceptions once under `http.headers`. Replay already
recognizes `x-amz-date`. Names are case-insensitive;
presence, occurrence count and order remain strict. Header IDs join the same
complete-value graph. Per-API request-header timestamp declarations are retired.

Use `async_api` only for recording lifecycle: select an API and original request
literal fields through `when`, and list successful terminal resources under
`end`. A Redis terminal may declare `occurrence` (default 1) for repeated success
on the same physical endpoint, database and key. A terminal can explicitly
select its physical database; omitted database selectors match any Source database. Failure and request deadlines use engine defaults;
they are not rule options. This change requires fresh recording evidence.
Replay retains async case ownership until the finite recorded dependencies are
actually consumed. Older complete Source inventories must independently prove
their configured completion before they can supply this tail.

Equal complete typed Source IDs must remain equal Target IDs, and distinct IDs
cannot merge. The engine maintains that correspondence internally. Source
selects the format branch; Target cannot select another branch to pass.
Dependency reads reuse established Target IDs and anchor unknown inputs.
See [global field formats](../../../../../docs/resource-field-contracts.md).

Draft discovery follows actual array structure: `/blocks/*/timestamp` covers
repeated elements across indexes and cases without guessing that numeric object
keys are arrays. Candidate IDs remain stable across witness cases/indexes; `locations`, `location_count` and
`locations_omitted` expose bounded concrete witness pointers. These are sampled
observations, not complete coverage or Source permission: drafts retain empty
proofs and `plan_ready: false`, and differing IDs do not authorize identities.

Global JSON formats cover every carrier; they have no API, resource, model or
SSE discriminator. Native protocol effects keep only the physical request and
causal ownership needed for that effect. Validate complete Source coverage
using independent Target witnesses and clocks where available. Use genuine
Replay when Target evidence is missing, and align each comparison with its
recording and attempt. `calendar_date` retains its required explicit `utc_offset`.

Replay recognizes standard SigV4 requests and presigned URLs. Signing date,
credential date and signature shape are checked while static URL components
stay exact. Configure trusted JWT keys under `signatures`. The engine
recognizes JWTs in supported value positions, verifies signatures, and
compares NumericDates and claims. Use `kind: jwt` with a named
`signature` to select an explicit profile at an exceptional path. `api`
request positions explicitly authorize time translation and re-signing.
API response positions retain extra nonce and expiry relationships.
[Signature profiles](../../../../../docs/signature-profiles.md)

Review changes to the complete typed policy document and retain the untouched
rules. For every altered selector, validate the affected payload and preserve
the original evidence. Use fresh Replay to cover the changed policy. Obtain
fresh recording evidence when the change affects acquisition.

## Three Comparison Surfaces

| Surface | Evidence and responsibility |
| --- | --- |
| `api.response` | Complete recorded and independently observed API responses |
| `dependency.request` | Complete recorded request and real Target client request |
| `dependency.response` | Complete recorded result and its explicit Replay delivery; materialization and verification remain separate |

Every decoded JSON carrier uses root `json.fields`, including HTTP/SSE, MySQL
JSON-valued columns and cache payloads. Unknown encodings compare exact bytes.
Source-recognized JSON requires valid Target JSON; format errors never fall back
to opaque comparison. Root `mysql` enables DATE/DATETIME/TIMESTAMP inference;
`mysql.tables` fields use table-only patterns across databases and describe
exceptional scalar formats. Source and Target physical connection identities
still match. Native SQL
origin mapping remains conservative and does not guess units from a column name.

```yaml
format: traffic-policy/v3
json:
  fields:
    /status_code: {kind: exact}
mysql: {}
rules: []
```

## Exact Remainder And Time

Time formats preserve offsets relative to independent Source/Target request
clocks. Multiple numeric units are chosen from Source and its own clock, never
from Target. Date-only values need an explicit format UTC offset, such as
`formats: [{format: calendar_date, utc_offset: '+08:00'}]`. Dependency delivery
translates time inputs so Target can preserve its recorded read/modify/write flow.
Verified historical time-copy facts require actual completed input delivery,
its matching request, both causal cutoffs and typed leaf equality.

All field paths are optional. Both absent passes without clocks; one-sided
presence fails. Time and identity fields accept paired nulls implicitly; null
versus a value or absent field fails. Fixed sentinels compare exactly without a
clock; no sentinel configuration is needed.

Automatic ID comparison maintains one-to-one correspondences at aligned
value positions. Explicit identity rules can connect complete typed values
across paths and carriers. JSON arrays and Protobuf repeated fields compare
in order. Use `brz-collections` in Target code to preserve Source iteration
order. Native signature, derivation and causal contracts retain their own
proof, scope and finite consumption.

An explicit string identity may supply `patterns` as one regular expression
or a list of alternatives. Each expression matches the entire string,
including when that string is a URL. Replay applies the same Source-selected
expression to the Target. Named captures participate as individual string IDs
and can reuse known correspondences during delivery. Leave captures unnamed
when they only constrain the shape.

Use `{kind: identity}` under `api.<selector>.response.json` or
`api.<selector>.response.headers` for an opaque output ID scoped to a
recorded API. Replay compares the complete value. A signed token inside that
value belongs to the Target's output verification. Incoming credential
renewal retains its request signing declaration.

Managed primary responses use positional IDs for unowned scalar outputs,
including complete signed-looking strings. An explicitly authored response
signature remains an assertion. In managed JSON responses, differences
among missing fields, nulls and empty strings are collected as mandatory
repair findings as the session continues. Their evidence identifies the
first affected sequence and the individual locations for repair.
Ordinary primary HTTP response headers and outgoing HTTP dependency request
headers can also defer to repair. Managed outbound HTTP prefers exact matches.
The normalized host, port, and HTTP method must match. Replay can infer
strategies for changed path segments and query values when slash boundaries,
query names, and repeated parameter counts match. Decoded request bodies can
also infer strategies for changed values at aligned positions. Body structure,
transport framing, and known signature checks still apply. These strategies
go to Target review alongside the other inferred time and ID comparisons.

Managed HTTP responses recognize DOCX from the Word package itself. Replay
compares the decompressed parts and treats a changed standard RFC3339
`dcterms:created` in `docProps/core.xml` as a relative time comparison.
The accepted time strategy appears in the ordinary inference review. A
declared response codec still selects its own comparison.

## Stateful And Source Effects

Use root `http.headers` for explicit global header formats. Replay recognizes
`x-amz-date` automatically. Header names are case-insensitive. Presence,
multiplicity, order, transport and integrity remain checked.

Use root `async_api` for a request whose business work outlives its response:

```yaml
async_api:
  POST /jobs:
    when: {/background: true}
    end:
      - mysql: {sql: "UPDATE jobs SET status = 'completed' WHERE id = ?"}
      - redis: {operation: DEL, key: 'job:finished:*'}
```

Declare actual final accesses proved from Source. The end entries are
alternatives. SQL matches the entire normalized statement and fixed literals;
`?` selects one scalar rather than a SQL fragment or table name. Redis selects
the command and physical key, with optional `occurrence` for repeated access to
that same endpoint/database/key. Terminal entries can explicitly select a
physical database. A case-owned dependency failure or the common request deadline
also completes recording, with no authored timeout or failure switch. Keep
the finite dependencies in the Case; do not replace this lifecycle with
process-owned exemptions. See [recording](../../../../../docs/recording.md).

Timer-driven APPEND batches, expiry calls and polling GETs retain finite matching.
To release an instrumented Target wait at a recorded dependency checkpoint, see
[Replay timers](../../../../../docs/replay-timers.md).

Ordinary global identity formats relate complete typed Source values automatically.
Use a typed native owner for additional protocol, contextual or stateful behavior:

- `identity`: narrow capture/reference rules, embedded copies and derivation
  beyond ordinary physical identity fields;
- `redis_sequence`: atomic steps and additional
  protocol relationships beyond ordinary global formats;
- `http_request`, `mysql_values`: native query/multipart or SQL
  parameters, typed values and physical result time columns;
- `input_jwt`, `response_jwt`, `response_generated`, `response_body` and
  `response_header_date`: their dedicated execution or assertion owner;
- `input_signed_timestamp`: source-verified sorted-field MD5 JSON timestamp
  rebasing with a frozen startup signing input; see
  [signed timestamp request rules](../../../../../docs/signed-timestamp-request-rules.md);
- `capture_http`, `capture_http_response`, `process_owned`
  and `finite_sharing`: acquisition, classification and finite sharing.

Follow discovered capability metadata for the exact effect schema. Source proof
belongs to the submitted plan proposal and its independent frozen evidence
snapshot. Published `policy.yaml` contains runtime declarations alone. Nested
permissions retain their Source explanation in the plan, whether locally
inherited or explicitly supplied; proof metadata is never needed to load a
runtime policy.
Source self-validation exercises complete traces in isolated state. It cannot
replace independent Target evidence; successful planning can still require
fresh Replay. Startup signing inputs are frozen by actual resolved file hash,
without copying secret values into a plan.

Ordinary resource identity fields translate established mappings on reads and
anchor unknown inputs. For supported Redis string and hash operations, finite
Replay also delivers the original bytes of a proven successful Target write.
Each read keeps its recorded slot and nil responses keep their original
shape. See [Redis write-to-read delivery](../../../../../docs/redis-read-back.md).

Process ownership does not prove target initialization or cache behavior.
Finite sharing does not authorize unused work, reusable snapshots, unrelated
connections or arbitrary response reuse. Protocol adapters retain framing,
authentication, lanes, request correlation, claims and consumption.
