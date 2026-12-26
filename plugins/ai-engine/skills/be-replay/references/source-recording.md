# Source instrumentation before the first recording

Check the [engine notification route](engine-notification.md) before launch.
Ask the user if none is established.

Start with the workload and Source revision. A successful capture only proves
that the observed traffic was recordable. It cannot detect a client that
bypassed interception or a clock read no one instrumented.

## 1. Find the gaps in code

Ask one question for each effect. Given the same ingress, configuration and
dependency replies, could two executions send different requests, choose
different branches, or return different values? Find the earliest independent
input or ordering decision responsible.

Walk in both directions before changing code.

- From the assembled router, middleware, startup, worker imports, schedule
  registry and shutdown hooks, follow calls **forward** to physical transports.
  Include auth, redirects, retries, pool setup, reconnect, streaming and cleanup.
  Check flags against the recording deployment. A route exclusion does not
  disable a background producer.
- From SQL arguments, Redis keys, TTLs, outgoing bodies, headers, response
  fields and branch predicates, trace **back** to the producer. Inspect ORM
  defaults, decorators, signers and SDK internals. Check error paths too.
- Compare concrete call sites with installed hooks. A wrapper around one HTTP
  library does not cover a storage SDK using its own client. Check import
  aliases captured before hook installation, worker processes and raw sockets.

Example search seeds for Python. Adapt to the project and inspect callers.
A match is a lead, never an instruction to wrap every occurrence.

```sh
rg -n 'include_router|lifespan|on_event|beat_schedule|shared_task|send_task|apply_async|\.delay\('
rg -n 'create_task|TaskGroup|BackgroundTasks|run_in_executor|to_thread|\.submit\(|Thread\('
rg -n 'create_engine|executemany|pymysql|redis|pipeline|pubsub|sendall|httpx|aiohttp|requests\.|urllib3|websockets|minio|boto3'
rg -n 'uuid|secrets\.|random\.|urandom|default_factory|onupdate|\.now\(|utcnow|time_ns|time\.time|presign|expires|nonce'
rg -n 'sleep\(|wait_for|timeout\(|call_later|backoff|heartbeat|lru_cache|TTLCache|inflight|invalidate'
```

Keep a short coverage table per distinct path. Group callers behind a verified
adapter and list bypasses separately. Record symbols and evidence, never secrets.

| Trigger and effect | Owner | Source hook or gap | Target seam | Probe |
| --- | --- | --- | --- | --- |
| Download signs URL | Case | Issued time inside signer | Wrap clock once | Cross a second boundary and verify expiry and signature |
| Multipart upload | Case child | Thread submission loses context | Context-bound HTTP | Two simultaneous uploads, two parts each |
| Reconnecting channel | Process path per channel | Register outside retry loop | Same full path and wait site | Two workers, reconnect one |
| Scheduled scan | Delivery | Worker entry and finish | Scheduler provider | Retry once and check separate deliveries |

Mark each row covered, missing, deliberately out of scope, or unexercised.
An unexercised branch still needs a probe or an explicit coverage note.

## 2. Add the smallest observation

Keep encoding and transport in a recording adapter installed before the
first observed operation in each process. With recording disabled, call the
original operation once. Preserve return values, exceptions, deadlines,
concurrency and cancellation. Do not generate extra business calls.

### Ownership and physical I/O

Use the [wire and Target binding table](source-target-integration.md#follow-one-operation-end-to-end).
Recorder supplies the Case ID and assigns seq. Source assigns task IDs and
a fresh operation ID per physical attempt. The same operation keeps its ID
through completion or cancellation. Never synthesize a Case when context is
lost. Use process scope only for independent work.

- At ingress bind `x-traffic-e2e-case-id` through the stream and restore prior
  context in cleanup. At spawn emit task start with parent before child I/O,
  then complete or cancel. For thread pools capture context at submission,
  restore it per invocation and reset it afterward. Register stable
  [worker paths](source-target-integration.md#choose-task-ownership) on both sides.
- On intercepted connections encode META as three space-separated fields
  `<case UUID or -> <task UUID> <operation UUID>`. HTTP uses
  `x-traffic-e2e-request-meta` on each actual send including upgrade and
  reconnect. Never mutate shared default headers. Check both sync and async
  transports and verify the recorder strips metadata before forwarding.
- Prefix MySQL text commands with `/*REPLAY.META <fields>*/ `. Check pool
  initialization, implicit ORM reads and transaction boundaries. A comment
  on PREPARE cannot identify each EXECUTE. Verify driver support separately.
- Pack Redis `REPLAY.META` and its three arguments as a RESP array immediately
  before each command under the same writer. Only the real command consumes
  a reply. Test setup, raw commands, pipelines and subscriptions.

### Independent values and decisions

| Need | Source observation | Target and probe |
| --- | --- | --- |
| Local UUID, random token or business instant | [Generated input](generated-inputs.md#bind-both-ends) with stable site, format and unit. Capture the original draw once. Use protected references for sensitive inputs. | Wrap the native expression once. Check owner, site and occurrence, then verify all derived fields exactly. |
| Cache affects branch or I/O | [Cache operation](coordinator-recording.md#local-cache) at lookup, write or invalidation. Include key digest, instance, hit/miss, joined load or write TTL. | LocalCache supplies the local value. Exercise cold, warm, concurrent and expired reads. |
| Wait controls visible work | Register before waiting. Report wake or cancel at the actual transition using the same context, site, stream and one-based occurrence. | [Wrap the wait](target-timers.md), preserve the original deadline. Exercise both timeout and early completion. |
| Queue crosses processes | [Scheduler](scheduler.md#record-source-events) submission, delivery start and outcome. Tag dedicated broker traffic separately. | Bind the delivered job and run its real handler. Business Redis commands still match individually. |

For example, observe the instant used to sign a URL. Recompute the expiry
and signature. A database-supplied expiry already has a source. Observe a
local clock used to decide whether it expired. Leave logging-only clocks,
pure formatting, arithmetic and authorization decisions alone.

Keep the two Source transports distinct. Application observations such as
task, generated value and cache events use the observation datagram socket
(`TRAFFIC_E2E_OBSERVATION_SOCKET`). After sealing, run
`be-replay inputs --recording-run-id ID --site SITE`. Compare the number of
draws and their formats with the executed business branches. Check
`source-observations.jsonl` for task starts and cache operations.
Replayable timer transitions use the Source timer stream socket
(`TRAFFIC_E2E_SOURCE_TIMER_SOCKET`). Send newline-terminated JSON with
`context, site, stream, occurrence, transition` and await the seq acknowledgement.
Scheduler frames use the same stream with the `scheduler ` prefix. Generic
sleep diagnostics alone cannot replay a wake. Never instrument the observer's
own transport recursively.

### Example call sites

These independent snippets use Wegent's recording-only Python adapter.
Adapt existing call sites. Do not run them as additional operations.

```python
# Wrap at submission, before leaving the request thread.
future = pool.submit(bind_worker_context(upload_part), part)
# Start once per configured worker, outside its reconnect loop.
worker = create_named_task(f"stream/channel:{channel_id}", serve(channel_id))
# Inside that worker, replace only the existing backoff.
await process_sleep("stream.reconnect", channel_id, delay)
# Preserve one business draw even if several requests use it.
issued = observed_time("download.issued", datetime.now(timezone.utc))
# Inside the cache, report the actual lookup and successful write at their sites.
local_cache_lookup("permissions", key, hit=found, joined_inflight=joined)
local_cache_write("permissions", key, ttl_seconds)
```

For a missing upload part, check the worker's outbound HTTP metadata first.
For a missing permission read, compare the cache decision before that read.
For a signed URL mismatch, check the issued instant and rounding before
comparing the signing code. Only the first example calls for a context fix.

## 3. Prove coverage before a long run

1. Run adapter tests with observation off and on. Compare business requests
   after stripping META, response count and cancellation. Check context
   isolation when two Cases use the same client or worker.
2. Build the instrumented Source, recreate the container and verify its image,
   revision, selected ingress and enabled workers. Use a short controlled
   capture with representative calls and a background tick. Explicitly
   exercise rare jobs in an isolated fixture when safe. Avoid live side effects.
3. For each probe, reconcile expected physical sends with captured admissions
   and terminal events. Check owner, parent and site counts against the code.
   Look for unexpected bootstrap owners, raw owner IDs, missing transports,
   duplicate draws, missing wake/cancel and dropped observations. Check
   work after the HTTP response. A minute without a daily job proves nothing
   about that job.
4. Stop normally. Verify readiness, completion reason, capture failures and
   manifest completeness. Preserve revision, image, trigger list and uncovered
   paths. On failure use [capture triage](coordinator-recording.md#recorder-exited-early).
   After fixing Source, repeat the failing probe on a new container before
   scaling up. Classify [old evidence](coordinator-recording.md#choose-coverage)
   separately. A new build cannot repair a previous recording.
