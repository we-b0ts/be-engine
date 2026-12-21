# Source events and Target bindings

Trace [generated inputs](generated-inputs.md) before capture or when an ID,
time, signature or derived value differs.

Use this guide for a new port or when [failure evidence](api-implementer-diagnosis.md)
points to missing or misattributed I/O. The examples describe Wegent's Python
`backend` and Rust `backend-rs`. Use equivalent boundaries in other projects.

## Follow one operation end to end

The gateway supplies `x-traffic-e2e-case-id` on ingress. All dependency calls
for that request share its Case ID. An async child keeps the Case, gets its
own task ID and records its parent. A process worker uses process scope.
Each operation has its own operation ID. Source seq is the recording's order.
Only the engine assigns it. Target code never needs a recorded seq or UUID.

| Boundary | Source observation | Target check |
| --- | --- | --- |
| HTTP ingress | `app/main.py` installs `app/core/replay_observation.py`. `Ingress` sets and restores request context. | Let the route framework create the current context. Check method, Case pattern, middleware and authentication before the handler. |
| MySQL | Prefix intercepted SQL with `/*REPLAY.META <case-or-dash> <task> <operation>*/`. | Inject `#[inject(mysql)] mysql: RequestMysql<'_>`. Keep the binding through pool checkout, transaction, refresh and cleanup. Compare SQL text and prepared commands separately. |
| Redis | Prefix each packed command with RESP `REPLAY.META` and the same three fields on the same connection. Recorder consumes the prefix without a reply. | Bind the shared pool once to the request, e.g. `redis.with_ctx(context)` for `RequestRedis` in OAuth. Pass the regular Redis interface to services. Check pipeline order and TTL units. |
| Outbound HTTP | Instrument the final transport, including sync clients and WebSocket handshakes. Recorder strips `x-traffic-e2e-request-meta`. | Inject `#[inject(upstream_http)] http: RequestHttp<'_>`. Bind every client, including the separate credentials lookup in `llm-proxy/src/route.rs`. |
| Async work | The task factory records lifecycle and parentage. Use `bind_worker_context` at thread, executor and MinIO submission. Restore context after each callback. | Use `brz_replay::context::spawn`, `child` or `scope` at the actual handoff. Keep context with queued work, including work after the response. Preserve parallelism. |
| Scheduled jobs | Record schedules, submissions, deliveries and outcomes. Tag only queue transport connections. | Share the replay provider with submitters and Worker. Scope each handler. [Scheduler matching](scheduler.md) |
| Timers | Distinguish generic sleep/wait observations from replayable register → wake or cancel events. Instrument waits that affect I/O, such as reconnect, SSE ping and HTTP timeout. | Keep business deadlines. Wrap the corresponding wait with `process_sleep!` or `request_timeout!` using matching site and stream. [Timer evidence](target-timers.md) |
| Local cache | Observe hit, miss, joining an in-flight load, write with TTL and invalidation. No cached payload is required. | Use `brz_ds::LocalCache` as in `project-coordination/src/loop_item_pages/page_cache.rs`. The recorded decision controls lookup and the local cache supplies the value. [Cache checks](api-implementer-runtime-diagnosis.md#local-cache-and-runtime-state) |

Enable observation at startup and only on intercepted transports. A missing
required metadata envelope fails recording. Check recording setup and capture
again. Keep socket configuration and metadata encoding in adapters and SDKs.
Avoid reading `BRZ_REPLAY_TIMER_SOCKET` in handlers, creating a fresh default
context during a request, or matching on credentials.

## Choose task ownership

For named workers, both sides build a unique full path inside the scope.
For example, Source `create_named_task` and Target `spawn_named` use
`dingtalk.stream/channel:<channel_id>` from the configured channel. Register
before the first dependency. Reconnect stays with that worker. The runtime
binds the two local task IDs by path. Their UUID strings can differ.

When a Source task starts with `parent_task_id` and no path, its dependencies
inherit the nearest named ancestor in the same scope. Keep that ancestor's
context on Target for equivalent inline or joined work. A named child has
its own binding. A missing parent or a different Case cannot supply a binding.

Choose by the trigger. Trace the first I/O back to its creator on each side.

| Trigger | Source and Target contract | Dependency example |
| --- | --- | --- |
| Request | Carry the ingress Case through response cleanup and callbacks. | `case=12345` |
| Long-running loop | Register once around the loop. Reuse context across ticks and reconnects. | `task=executor.stalled_sweep` |
| Concurrent configured workers | Append a stable instance key available to both sides. | `task=stream/channel:123` |
| Scheduler delivery | Supply the job name, emit Start before handler I/O and finish in that scope. Each retry gets a fresh Start. | `schedule=celery.scan_robot_queue/23456` |
| Temporary child | Inherit by default. Name only independently matched branches with a reproducible discriminator. | `case=12345/upload:1` |

Keep each full path unique within its scope for the recording. Use slash-separated
segments of ASCII letters, digits, dots, underscores, hyphens or colons, up to
512 bytes total. Empty, `.` and `..` segments are invalid. Avoid thread IDs,
spawn order, credentials and random suffixes. Repeated callbacks from a periodic
scheduler need a persistent owner or distinct deliveries. Re-registering the
same process path with a fresh UUID every tick breaks the binding.

At a blocked seq compare the inline owner with the arriving context. Inspect
`source-observations.jsonl` for task starts and parents, and the scheduler
Start for a delivery. A raw `owner=` can indicate an early or missing process
declaration. Check the task factory, thread handoff and Target registration
before relaxing any comparison. Test two concurrent instances, two successive
ticks or retries, and a child running after its parent returns. Keep recorded
sequences and UUIDs out of business code.

## Repair old ownership only with proof

Choose the narrowest proven correction in `.traffic-e2e/regression.yaml`.
These independent examples apply only to the quoted recording ID.

```yaml
version: 1
recordings:
  "20261123161021":
    task_paths:
      - path: dingtalk.stream/channel:42
        source_task_id: 40a14b78-58f9-4317-a9ce-3e8eb7ae16eb
    task_parents:
      - source_task_id: 6315ef26-35aa-4829-a5ff-f2a67bff1b8c
        parent_path: service.scan
        evidence_seq: 210
    task_ownership:
      - source_task_id: 82c4a078-070e-4647-b482-0e24ee8fde76
        case_request_seq: 120
    dependency_ownership:
      - case_request_seq: 250
        dependency_seqs: [258, 271]
```

- **Missing name** → `task_paths` supplies a path for an old Source task.
  Include `case_request_seq` only for a Case-scoped path. Target registers
  its live ID. No `target_task_id` is stored.
- **Missing process parent** → use `task_parents` only when a child lost its
  start event. Verify its complete dependency list and identify the existing
  named parent from the Source call chain. Point to a process dependency of
  the child. This cannot reassign named children or replace recorded parents.
- **Whole task lost its parent** → `task_ownership` moves a declared process
  task to one Case. Prove exclusive ownership across the recording.
- **Shared fallback worker** → `dependency_ownership` assigns individual
  admission seqs. For MinIO, trace each part to the upload opened by that
  request. Leave unrelated parts on the shared worker untouched.

Keep selectors disjoint. Use primary request seqs for Cases and admission
seqs for dependencies. Leave sealed data untouched. Return the recording ID, proof and
tests with the [appropriate handoff](api-implementer-delivery.md). Keep
private corrections local. Check membership with `sequences` after
integration. Replay freezes the bindings for the attempt. Fix propagation in
Source for future recordings when possible.

## Separate verification hooks from a production release

The examples above describe a verification checkout. On a release branch the
observation module and task wrappers may be absent. Before recording or replay,
check the branch, restore commit and build environment. A missing hook can
explain a missing Case or timer even when the handler is correct.

When preparing a release, review the verification commit against its parent.
A diff between branches after a rebase can include unrelated upstream changes.

- Keep route ownership, authentication, business fixes, request context and
  injected HTTP, MySQL and Redis clients. Keep the ordinary SQL bindings,
  transaction boundaries, queue order, cancellation, timeouts and cache TTL.
- Isolate Source startup hooks **and** their call sites in thread pools, named
  tasks, cache operations and waits. On Target, check runtime startup, queued
  context, timer macros, clock overrides and the cache controller. Preserve
  native task spawning, parallelism and the actual cache.
- Inspect paths that bypass SDKs. A raw Redis `SUBSCRIBE` writer can prepend
  metadata. A SQL adapter can render bound values only for replay. An
  `x-traffic-e2e-id-aliases` reader can affect set iteration through hashing.
  Keep real IDs and normal parameter binding in production.
- Build production with `BRZ_REPLAY_TIMER_SOCKET` **unset** at compile time.
  Check the pinned SDK's build guards. A transitive dependency in the lockfile
  alone says nothing about emitted metadata. Test the ordinary wire path.
- Hand off the verification base and restore commit together. Check that
  applying it on that base reproduces the verified tree. After upstream
  changes, reconcile the hooks and revalidate before reusing the evidence.
