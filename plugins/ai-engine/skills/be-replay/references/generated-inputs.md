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

### One-time values already present in a protected JSON response

If a Case creates a random ticket, uses its hash in Redis and returns the
ticket in a URL, record only a selector. A Source adapter emits a generated
text sample named `response_ref/<site>` with regex `.+`. Its value is a JSON
string containing `pointer` (JSON Pointer), `extract` (regex with one capture)
and `pattern` (full candidate constraint). The adapter returns the original
ticket unchanged. Never put the ticket itself in a selector or diagnostics.

Replay joins response parts for that same Case and validates the extracted
text. Target wraps the original generator once with `generated::text` using
the unprefixed site. Keep hashing and URL construction unchanged. Use this
only for one draw per site per Case with a complete JSON response. A missing
field, cancellation or redaction cannot establish the original input. Do not
use this to substitute a business result, signature or authorization decision.

### High-entropy values sent in a dependency request

For a one-time generated string in an outbound JSON payload, emit a text
reference with regex `.+` under the same Case. Use the SHA-256 digest of the
original UTF-8 string in lowercase hex and the full generator regex. Keep raw
values out of the reference, logs and handoffs. Avoid low-entropy fields.

- `redis_ref/<site>` carries JSON fields `sha256`, `pattern`, `index` (zero-based
  command argument) and `pointer` (JSON Pointer to the string in that argument).
- `http_ref/<site>` carries `sha256`, `pattern`, `pointer`, `encoding` (`text` or
  `base64`) and `extract` (regex with one capture group). Select the field in
  the request JSON, decode that field and capture only the generated input.
  For missing events use the same fields with `kind: http_request` and the
  dependency admission as `evidence_seq` in the local correction.

Target wraps the native generator once with `brz_replay::generated::text`
using the original site without the reference prefix. Verify that each
reference can resolve from a complete request in the same Case. If a failure
path never sends the value, do not emit an orphan reference.

### One-time values already present in a protected MySQL request

For a high-entropy random input written as a plain single-quoted MySQL
literal, Source may emit one text sample named `sql_ref/<site>` with regex
`.+`. Its value is a JSON string with two fields. Set `sha256` to the 64
lowercase hex digits of the SHA-256 digest of the unquoted UTF-8 value and
`pattern` to the generator's full-match regex. Keep the value out of the
selector, diagnostics and logs. Avoid low-entropy inputs that could be guessed
from their digest.

Replay reads only MySQL requests admitted to the same Case. It ignores
comments, escaped values, other quoting styles and bound parameters. Missing
matches, invalid patterns or a conflicting sample at the same site fail the
load. Target uses `generated::text` with the unprefixed site. Both the
recorded literal and the Target candidate must match the declared pattern.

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

Read `be-replay status` and the assigned `be-replay task TASK_ID`. Compare
`failure.request_context.source` with all `arrivals`. Check missing context
and owner first, then the earliest unequal field. Read the entire Case/task.
When available, `request_context.generated_inputs` lists up to four sites for
the expected owner with consumption counts and last/next observation numbers.
It is a diagnostic hint. An earlier draw may still affect later work.

```sh
be-replay sequences --assignment-id "$assignment"
be-replay events --recording-run-id "$run" --seq "$seq"
be-replay dependency --recording-run-id "$run" "$admission_seq"
jq -c 'select(.event.generated_value) | [.sequence,.event.context.scope,.event.context.task_id,.event.generated_value.site,.event.generated_value.input.format]' \
  ".traffic-e2e/local/artifacts/recordings/$run/source-observations.jsonl"
```

| Evidence | Next check |
| --- | --- |
| No arrival | Trace the preceding branch, task start, cache decision, timer or missing dependency reply. |
| Wrong owner or unbound process task | Check BrzCtx across thread, spawn, callback and scheduler boundaries and the full registered path. |
| No Source event | Check scope, site and recording build. If Source omitted the draw, instrument and re-record. Never edit sealed evidence. |
| Extra or unconsumed input | Compare call counts, memoization, retries and exits. Find the first skipped or repeated call, including shutdown work. |
| Format mismatch | Check clock units, precision and the typed SDK function. |
| Invalid candidate | Inspect Source constraint and native Target generator, including UUID variant, spelling and length. The failed draw is not consumed. Keep both values out of reports. |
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
`evidence_seq`. Use the next existing Source observation sequence from
`source-observations.jsonl` for that exact owner and site. Verify the entire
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

Use literals for non-secret values only. For credentials reference the
original JSON via `kind: response_part` or `kind: redis_argument` (also
supply the zero-based argument `index`), with a JSON `pointer` and
`pattern` matching the generated text. For a response string containing
a token, set `extract` to a regex with exactly one capture group. The
first match supplies the token. For a plain quoted literal in a MySQL
request, use `kind: mysql_literal`, the literal's lowercase SHA-256
digest as `sha256`, and a `pattern`. Set `evidence_seq` to that request's
admission sequence. Never copy credentials into reports.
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
Use the sequence from source-observations.jsonl, not the dependency sequence.

```yaml
generated_sites:
  - observation: 413
    source_site: rpc.request_id
    target_site: rpc.device_a.request_id
```

This changes only the site. The original value, format, owner, and consumption
checks remain in force. Duplicate, missing and wrong-site observations fail
preparation. Never infer a destination from Target arrival order.
