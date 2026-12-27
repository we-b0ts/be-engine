# Generated inputs

Reproduce each independent input once. Let Target compute and verify every
consequence. Start with the first effect that can differ across two executions
of the same Source request with the same dependency replies.

Replay checks what Target **sends** and delivers what Source **received**.
For example, a Redis `PUBLISH` must match the channel and message. JSON
object order and whitespace may differ. The publisher receives the recorded
subscriber count. A subscriber receives the recorded push bytes, even for
a local publication. A later `GET` likewise returns the recorded value.
If a consumer sees a different ID, check the original generation site and
owner before changing the consumer. Keep API output assertions in place.

New recordings with observation capture enabled seal both
`source-generated-inputs.jsonl` and `source-observations.jsonl`. Keep them
together. Re-record older captures with a single mixed log. Check
`be-replay inputs --recording-run-id ID` after sealing.

## Find the boundary before recording

1. For each route, startup hook and job, walk **back** from branch conditions,
   SQL arguments, Redis keys and scripts, outbound headers, payloads, returned
   values and work after the response. Include error, retry and cancellation
   paths. Look through helpers, ORM defaults and client libraries.
2. Stop at the first origin. A request field, startup setting or database
   result already has a replay source. A pure transformation belongs in
   Target code. A local clock read or random draw affecting the result needs
   an observation. Search for candidates, then follow their uses.
   `rg 'uuid[47]|uuid1|token_hex|randint|time\.time|datetime\.now|utcnow|default_factory|do_acquire'`
   and `rg 'new_v[47]|random|Utc::now|SystemTime::now|from_entropy'` are starting points.
3. Instrument only the relevant calls at the point of use. Keep shared
   formatting helpers, logging, metrics, tracing and the global clock untouched.
   Use [timers](target-timers.md) for wake/cancel order, [cache](api-implementer-runtime-diagnosis.md#local-cache-and-runtime-state)
   for hit/miss and [scheduler](scheduler.md) for job delivery.
4. Record under the original Case or a named process task. Register full
   paths before sampling. Unnamed children inherit the nearest named owner,
   or the Case for ordinary request work. Give parallel workers independent
   deterministic paths when their samples could race. [Context transfer](source-target-integration.md)

| First input | Record once | Recompute on Target |
| --- | --- | --- |
| Redis lock owner | The token actually passed to the acquire operation | SET, renewal and Lua release with that same token |
| Time used in a query | Actual wall time at the read site | Cutoff, rounding, timezone conversion, SQL literal and TTL |
| Locally generated ID | UUID or integer before formatting | Redis key, row references, URL encoding and response |
| Signed request | Authorized non-secret nonce and clock inputs | Claims, serialization and signing using configured key references |

Two fields named `completed_at` can come from different reads. In a worker
transition, inspect the subtask update, ORM update stamp, parent JSON,
parent row and notification separately. Reuse one sample only when Source
actually reused the value. Lock renewal also has two independent concerns.
Sample the owner once and replay the watchdog wait through the timer SDK.

Never record keys, credentials, bearer tokens, final signatures or a computed
business decision as generated inputs. Keep protected observations local.
When an auth library uses its own clock, inject the sampled instant at its
supported signing or validation boundary. Preserve verification.

### Referencing protected inputs

For a high-entropy draw already present in a protected exchange, keep the
original `site` on both sides. Emit `reference` in place of `input` and
`constraint` inside the normal `generated_value` event. Use one reference per
Case, owner and site. A site is an opaque name. Remove any transport prefix
and nested JSON string from the Source adapter before making a new recording.
The recorder checks the provider and selector as the observation arrives.

Use this only when the path actually sends the draw. Verify both success
and error paths during a small capture. A low-entropy value can be guessed
from a digest. Never put the draw in the selector, site, pattern or a log.
Keep authorization decisions, signatures and business results out of this
mechanism. Wrap the native generator once with `brz_replay::generated::text`
and keep all uses of the result, including hashing and formatting, in Target.

#### Dependency request

Build the inner event from the original UTF-8 draw. A Python adapter can use
this code immediately before it emits the observation.

```python
from hashlib import sha256

generated_value = {
    "site": "jobs.ticket",
    "reference": {
        "kind": "request",
        "protocol": "redis",
        "selector": {"kind": "argument", "index": 1, "pointer": "/ticket"},
        "sha256": sha256(ticket.encode("utf-8")).hexdigest(),
        "pattern": "[0-9a-f]{32}",
    },
}
```

Choose a selector provided by the installed protocol. Replay uses only
complete requests admitted to the same Case. A coincident request on the
same connection or a different Case cannot supply this input. The recorded
value must match the digest. Both it and the Target candidate must match
the complete `pattern`.

| Protocol | Selector | Selection |
| --- | --- | --- |
| `redis` | `{"kind":"argument","index":1,"pointer":"/ticket"}` | JSON string inside the zero-based command argument |
| `http` or `https` | `{"kind":"body","pointer":"/payload","encoding":"base64","extract":"id=([0-9a-f]+)"}` | JSON string in the request body, decoded as `base64` or `text`, then one capture group |
| `mysql` | `{"kind":"quoted_literal"}` | Plain single-quoted literal in SQL, excluding comments, escaped forms and bound parameters |

For another provider, use its declared selector shape. A missing provider,
unknown selector field, digest mismatch or duplicate input must be resolved
before retry. Do not change a field comparison to hide missing data.

#### Primary response

For a ticket embedded in a response URL, send this inner object.

```json
{"site":"jobs.ticket","reference":{"kind":"response","pointer":"/url","extract":"[?&]key=([0-9a-f]+)","pattern":"[0-9a-f]{32}"}}
```

Replay joins parts through the response end in that Case. Cancellation
or an open response at Stop cannot establish a draw. Select a string by
JSON Pointer and match exactly once with one capture group. A duplicate JSON
key, missing string, redaction or multiple matches makes this route unsuitable.
Keep the original generator and URL construction in place.

## Choose the smallest contract the application needs

Declare it at Source, never in policy YAML. Use the generator's return type
and its consumers, not the appearance of one captured value. Changing this
contract requires a new recording. Use the same site string on both sides.

| What Source actually reads | Python adapter arguments | Target SDK function |
| --- | --- | --- |
| Instant used as a datetime | `observed_time(site, dt)` (naive UTC needs `utc=True`) | `brz_replay::now!(site, Utc::now())` or `Local::now()` inside the macro |
| Integer Unix time | `format="unix_seconds"`, `"unix_millis"` or `"unix_micros"` | same name, returns i64 |
| Fractional Unix seconds, e.g. `time.time()` | `format="unix_seconds_f64"` | `unix_seconds_f64`, returns f64 |
| Clock supplying RFC 3339 text with offset | `format="rfc3339"` | `rfc3339`, preserves original spelling |
| UUID with version and RFC variant | `format="uuid_v4"` or `"uuid_v7"`, add `encoding="hex"` for compact | `uuid_v4` or `uuid_v7`, returns String |
| Opaque lowercase hex or ASCII letters and digits | `format="hex"` or `"alphanumeric"`, `length=N` | `text` |
| Digit string, possibly leading zeros | `format="decimal"`, optional `length=N` | `text` |
| Random signed 64-bit number | `format="integer"` | `integer` |
| Other non-secret string | `format="regex", pattern=r"job-[A-Z]{6}"` | `text` |

The macro wraps a native expression. The typed functions in
`brz_replay::generated` below take the site and a native generator closure.
Clocks skip the closure during Replay. Never infer units from digit count or
sample a formatted result when the program formats a clock read itself.
For IDs the SDK calls a side-effect-free generator once. The engine validates
the Source draw on capture and the candidate on Replay against the same
contract. It returns the original Source value. A format check cannot prove
randomness or uniqueness. Keep database sequences and stateful allocation
in their owning resource.

Socket.IO host IDs are UUID v4 in compact lowercase hex. A Redis lock owner
can be opaque 32-digit hex even if its producer happens to use a UUID.
Choose `hex` only when UUID semantics do not matter. Regex is a last resort,
full string Rust regex, 1–512 pattern bytes. Never use a catch-all.

## Bind both ends

Example using Wegent's Python recording adapter and brz-replay 0.1.27.
Capture the actual draw once, return the original value unchanged, and
reuse it wherever Source did. Preserve naive versus aware time semantics.

```python
now = observed_time("jobs.due.now", datetime.now(timezone.utc))
owner = generated("jobs.lock_owner", make_owner(), format="hex", length=32)
host = generated("socketio.host", uuid.uuid4().hex, format="uuid_v4", encoding="hex")
seconds = generated("pipeline.due.seconds", time.time(), format="unix_seconds_f64")
```

```rust
let now = brz_replay::now!("jobs.due.now", chrono::Utc::now()).await?;
let owner = brz_replay::generated::text("jobs.lock_owner", make_owner).await?;
let host = brz_replay::generated::uuid_v4("socketio.host", uuid4_hex).await?;
let seconds = brz_replay::generated::unix_seconds_f64("pipeline.due.seconds", read_seconds).await?;
```

Use the current BrzCtx. SDK generators run normally outside Replay. Propagate
SDK failures. Avoid process-global hooks, direct socket access, fallback to
a fresh draw, recording IDs and hardcoded seq numbers in Target.

### Check that the wrapper can be removed

If a helper reads and formats time, lift the read to its caller. Keep the
formatter synchronous and pass it the instant. Wrap only the original read
with one SDK call, preferably on one line.

```rust
let clock = brz_replay::now!("subtask.completed", chrono::Local::now()).await?;
let completed_at = local_datetime(clock);
```

For release replace the first line with `let clock = chrono::Local::now();`.
The formatter and every consumer stay unchanged. Keep the SQL or JSON format
in the formatter. Do not pass a site to it, embed SDK calls in it, or read
the clock again inside it. Native execution evaluates the expression once.
Replay consumes one recorded instant and skips the live read. Apply the
same removal check to IDs and waits. For example, replace only the sleep
with `brz_replay::process_sleep!(timer, tokio::time::sleep(interval)).await`
and leave the polling loop intact.

The Source adapter sends the following event through its normal observation
transport, using a fresh operation ID and the actual monotonic timestamp.

```json
{"kind":"generated_value","phase":"complete","monotonic_ns":123,"context":{"scope":{"kind":"process"},"task_id":"00000000-0000-4000-8000-000000000001","operation_id":"00000000-0000-4000-8000-000000000002"},"generated_value":{"site":"jobs.due.now","input":{"format":"unix_micros","value":1700000000123456}}}
```

Use stable semantic sites (1–128 ASCII letters, digits or `._-/`).
On the wire, string contracts use `input.format="text"` and a sibling
`constraint` such as `{"kind":"hex","length":32}` or
`{"kind":"regex","pattern":"job-[A-Z]{6}"}`. Text requires 1–1024 UTF-8 bytes
without control characters. UUID formats default to lowercase hyphenated
spelling and use the hex constraint of length 32 for compact spelling.
Fractional seconds use the round-trippable decimal string from `repr`.
Other numeric inputs are JSON integers. RFC 3339 is a string.

Each owner/site consumes occurrences in recording order with
an exact format check. Independent sites do not serialize each other.
When recording a process singleton, observe it once. Bind it before the
first consumer can create a different value. For example, a Socket.IO
subscriber checking an incoming message for self-echo should only read an
existing local identity. Allocating a fresh identity there can prevent the
ACK worker from binding the recorded value. Also inspect early publishers.
A startup job can emit before the first ACK probe. Bind the shared identity
before starting jobs, leaving the first probe and its timer at their usual
point. For new captures observe the ID at manager initialization. For a
sample already owned by a named worker, prepare that worker under its bound
context once and start its I/O later. Check that all senders reuse the ID.

Observation numbers are local to the sealed sidecar, separate from traffic seq.

## Diagnose the first divergence

Read `be-replay status` and the assigned `be-replay task TASK_ID`. When
`failure.generated_context` is present, start with `kind` and `focus`.
Use `case_request_seq` or `source_task_id` to find the producer. Compare
`target_task_id` and `target_format` with that owner's binding and
`next_format`. The traffic cursor in `failure.seq` may point at another
request or at process exit. `failure.queries.case` follows the input owner.

- `last_observation` and `next_observation` are Source observation numbers.
  `last_evidence_seq` and `next_evidence_seq` are traffic evidence for
  corrections. Keep those number spaces separate.
- For `unconsumed`, group `focus` plus `other_sites` by owner. Every listed
  stream has a missing call. Up to eight streams appear. `total_pending`
  counts draws, `omitted_sites` counts additional streams. The exit event
  covers one named worker. Other Cases keep their own request sequences.
  Check additional worker streams with their owners. Inspect each affected
  producer and its callers before retrying.
- For any other `kind`, `other_sites` gives up to four nearby streams for
  the same owner. Their remaining draws may still be valid future work.
  For `delivery_failed` check the SDK connection and Target exit first.
- For a dependency blocker, compare `failure.request_context.source` with
  all `arrivals`. Use `request_context.generated_inputs` to find recent
  draws for that owner. Follow the entire Case or task from the earliest
  differing input to the affected operation.

```sh
be-replay sequences --assignment-id "$assignment"
be-replay events --recording-run-id "$run" --seq "$seq"
be-replay dependency --recording-run-id "$run" "$admission_seq"
be-replay inputs --recording-run-id "$run" --case-request-seq "$request_seq"
```

On an assignment start with `task.guide.inputs`. The coordinator uses
`failure.queries.inputs` and any `failure.queries.other_inputs` for the whole
failure. Run each returned argument array with `be-replay`. A command can
select several Cases with repeated `--case-request-seq`. Each command
includes the exact `--run-key` and `--attempt`. Omitting both shows the sealed Source
alone, useful immediately after recording. A renamed site preserves
`source_site`. An inherited task preserves `observed_task_id` alongside the
named `source_task_id`. No values, selectors or constraints are returned.

Filter by `--site` (effective name), `--source-task-id` (observed or named),
`--observation` (recorded sample), or `--evidence-seq` (restored draw).
Follow `next` unchanged for more rows. Compare `matched_draws` with the
number of actual calls. One `repeat` row can represent several draws.
Recorded samples appear first. Place corrections using `before_observation`
or `after_last_observation` on their own stream. Never sort the two clocks
together.

| Evidence | Next check |
| --- | --- |
| No arrival | Trace the preceding branch, task start, cache decision, timer or missing dependency reply. |
| Wrong owner or unbound process task | Check BrzCtx across thread, spawn, callback and scheduler boundaries and the full registered path. |
| `missing_site` | Check scope, site and recording build. If Source omitted the draw, instrument and re-record. Never edit sealed evidence. |
| `extra_draw` or `unconsumed` | Compare call counts, memoization, retries and exits. Find the first skipped or repeated call, including shutdown work. |
| `wrong_format` | Check clock units, precision and the typed SDK function. |
| `invalid_candidate` | Inspect Source constraint and native Target generator, including UUID variant, spelling and length. The failed draw is not consumed. Keep both values out of reports. |
| Input consumed but output differs | Check reuse, arithmetic, serialization, ordering and authentication. Fix the implementation. Adding a mapping would hide the defect. |

Deliver the owner, site, occurrence, Source symbol, first divergent seq,
affected sequences, fix commit and focused checks. Escalate missing Source
coverage to the coordinator with the required capture change. For a Target-only
fix reuse the same recording. Verify the full session including exhaustion and
deferred differences. [Handoff](api-implementer-delivery.md)

### Recover an omitted Case input in a sealed recording

Instrument Source for future captures first. Group missing draws by site and
count affected Cases across the recording before adding entries.

- For roughly ten isolated, verifiable omissions, use the local corrections
  below and run the full session. The count is a guideline.
- If every request needs a new entry, stop even if the first sample is small.
  For example, a missing signing clock on every download needs a Source
  observation. Avoid generating O(n) mappings for the batch.
- For that batch, select one complete Case per API (method and route pattern).
  Use the assignment's `be-replay sequences` command. Trace the request,
  dependencies, response and post-response work. Fix implementation gaps.
  Record the representative Case seq, checks and unresolved inputs. Mark the
  batch as sample-only. Verify the missing sites in a fresh capture before
  starting full Replay.

If the original value can be established from the same Case, use a local,
recording-scoped entry in
`.traffic-e2e/regression.yaml`. Leave the sealed files unchanged.

```yaml
version: 1
recordings:
  "20260101000000":
    generated_inputs:
      - case_request_seq: 42
        evidence_seq: 47
        site: document.created
        source:
          kind: literal
          input: {format: unix_seconds, value: 1767225600}
```

For a named process task, replace `case_request_seq` with the
`source_task_id` from the dependency's observation. For a named child
within a Case, specify both fields. The dependency at `evidence_seq` must
carry the exact named task ID and the matching Case or process scope. A scheduler
delivery has its own ID, even when multiple deliveries share a job name.
Use the recorded ID only in local corrections. Keep application code independent
of the recording. Response parts require a Case.

If only some draws are missing, specify `before_observation` beside
`evidence_seq`. Use the next existing `observation` from `inputs`
for that exact owner and site. Verify the entire
ordered stream against dependency evidence first. Each correction inserts one
draw of the same format without replacing the anchor. Multiple gaps before
one anchor use ascending evidence sequence. For missing draws at the end,
use `after_last_observation` with the last recorded observation on the same
stream. The engine rejects an earlier anchor. Use only one anchor per draw
and never combine an anchor with `repeat`. Check each site independently,
even when an ID and timestamp usually occur together.

For a small number of identical clock runs in one Case, set `repeat` next to
`site` to the exact number of consecutive draws (1–255, including the first).
Verify each draw from evidence in generation order, which may differ from
response order. Each draw is consumed separately. Never repeat an ID or secret.

Use literals for non-secret values only. For a high-entropy input already
present in a protected dependency request, put the same
[request reference](#dependency-request) directly under `source`.
Set `evidence_seq` to the exact dependency admission. The correction must
supply the protocol, selector, lowercase SHA-256 digest and full pattern.
The recorder and correction paths share selector validation.

For one complete JSON document in an individual response part, set
`evidence_seq` to that part. Specify `source.kind: response_part`, `pointer`
and `pattern`. Use `extract` only for a substring with one unambiguous
capture. For a split document, instrument the original draw and record again.
Keep protected text, candidate strings and digests out of reports.
The engine checks Case membership and orders repeated draws by evidence
sequence. It rejects overrides of recorded sites. Verify each derivation
and document any uncertainty. If the value cannot be recovered reliably,
re-record. Keep Target generation and downstream comparisons unchanged.

## Concurrent draws under one owner

If two concurrent requests carry each other's generated values, check whether
they share a site. Include a stable destination discriminator in the site on
both sides, derived from the same delivered input. Keep fan-out concurrent.

For an older recording, when a downstream request proves which destination
used a unique draw, add a row under that recording in local regression.yaml.
Use `observation` from `be-replay inputs` for the recorded draw.

```yaml
generated_sites:
  - observation: 413
    source_site: rpc.request_id
    target_site: rpc.device_a.request_id
```

This changes only the site. The original value, format, owner, and consumption
checks remain in force. Duplicate, missing and wrong-site observations fail
preparation. Never infer a destination from Target arrival order.
