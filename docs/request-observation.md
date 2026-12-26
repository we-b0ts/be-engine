# Request observations for Session recording and Replay

Managed HTTP ingress assigns one Case ID per admitted request. Source receives
it in `x-traffic-e2e-case-id`. Replay sends the same ID when it dispatches the
recorded request to Target. The gateway replaces caller-supplied values, and
the header stays out of the stored request and the Target assertion snapshot.
The engine uses the ID to correlate dependency requests with HTTP ingress.

| Field | Who assigns it | Lifetime |
| --- | --- | --- |
| Case ID | Recorder, from the admitted primary event's sequence and recording identity | The request and descendants that inherit its context. Replay rebuilds the same ID from the primary row. |
| Task ID | Application instrumentation, at root task entry or an instrumented spawn | One application task. A child inherits the Case scope and gets a fresh task ID. |
| Operation ID | Dependency adapter, before each physical operation | One command or observed operation. Its start, completion and cancellation share the ID. A retry gets a new operation ID. |
| Session sequence | Recorder, when appending each event | Global event order within the recording. Applications supply their own IDs independently of this order. |

Use an explicit process scope for startup, shutdown and independent background
tasks. A task spawned on behalf of a Case can keep its Case context past the
HTTP response. The Recorder validates Case references against its admitted
primary requests.
The primary row supplies the HTTP method and route for every dependency
carrying its Case ID.

## Redis in this version

Each application command on a managed Source RESP2 connection carries a
prefix. The client writes the prefix and original command together under the
same connection writer, with one reply slot for the original command.

```text
REPLAY.META <case UUID or -> <task UUID> <operation UUID>
GET key
```

Both lines represent RESP arrays. This also applies to a pipeline, with one
prefix per command, and to connection setup commands. Connection setup without
an HTTP parent uses the process scope. The Recorder and Replay consume the
prefix locally. The original command owns the upstream write, reply slot and
command sequence. The Recorder stores the metadata alongside each captured
Redis exchange in the existing dependency ledger. Redis executes the original bytes
normally. Server-initiated Pub/Sub deliveries still use their recorded
subscription anchor.

The Recorder rejects missing, malformed, duplicated or orphaned prefixes and
unknown Case IDs. It closes primary request admission before reporting a
recording failure. Already admitted primary exchanges can finish while the
recording service shuts down Source and finalizes capture. A failed run cannot
be used as a sealed replay input. These checks apply to the Redis provider in
managed Session recording. The version uses supported native RESP2 commands.

Replay indexes requests by observation scope alongside endpoint, protocol and
command shape. It compares command bytes and applies the existing value rules
within that scope. Session connection, transaction and write-receipt
constraints still govern selection and delivery. Source and Target can
allocate their task and operation UUIDs independently. These UUIDs are
diagnostic correlation in this version.

## Application instrumentation

Managed recording can enable `TRAFFIC_E2E_SOURCE_OBSERVATIONS=true`. The
Recorder receives events on one private Unix datagram socket. Each row carries
a unique observation sequence, recorder receipt time, application context
and monotonic timestamp. The collector writes each event once. It seals
`source-generated-inputs.jsonl` for generated values and references, and
`source-observations.jsonl` for task, cache and other activity. Sequences
are increasing within each log and gaps are expected. Keep both logs, even
when empty. Re-record a capture with the former single observation log.
Recordings with observation capture disabled have neither log.

The manager reads task and cache activity. It also checks Case ownership in
the generated log when a task correction needs cross-scope proof. Replay
independently verifies the generated log before serving draws. Run
`be-replay inputs --recording-run-id ID` to inspect their origins and formats.
Native dependency admissions have a separate sequence space. Use the Case
and task identities to relate an observation to a dependency.

Put access to the ingress header in Source middleware and the Target
`brz_replay` SDK. A task-local context carries scope and task identity.
Instrumented spawn establishes a child context. Dependency adapters allocate
operation IDs and serialize metadata at the same boundary where they enqueue
the real request. A Target application can use a small SDK call at this
boundary and let the SDK own the wire protocol.

The engine provides the typed context and the Redis prefix encoder in this
version. The application SDK integration and the remaining adapters use the
same context contract.

| Boundary | Adapter design |
| --- | --- |
| MySQL | Instrumented Source recording requires a leading `/*REPLAY.META <case UUID or -> <task UUID> <operation UUID>*/ ` on text SQL commands. Capture validates the Case, records the observation and removes the comment before forwarding. The SQL and connection transaction rules still drive Target matching. Prepared executions need a separate per-execution boundary. |
| Outbound HTTP | Attach metadata in a reserved header on intercepted requests. The engine consumes it before forwarding and excludes it from header comparison. |
| Clock reads | Record the returned value and the clock type at the SDK call site. Replay can supply the recorded value to the corresponding SDK call. Wall time and monotonic time have separate semantics. |
| Sleep and waits | Record start plus the observed outcome, such as wake, timeout or cancellation. The Target SDK exposes the same wait boundary and lets the engine release the matching wait. Record cancellation where it is actually observed, including drop or abort where applicable. |

Before using task identity for matching, define a stable cross-runtime
correspondence based on the parent task, a shared call-site identifier and
the occurrence at that site. A Source wake event only gives the engine a
boundary to release. A Target wait or cancellation point has to participate
through the SDK for the engine to control that boundary.

For explicit observations, put the operation kind, call site and phase
alongside the shared context. The Recorder sequences observations as they
arrive. It checks that each terminal observation refers to an admitted
operation and validates required start/outcome pairs before sealing. Keep
transport delivery receipts for dependency replies so the engine can tell
when an upstream response reached the client and when the application
actually resumed or observed cancellation.

## Local verification

```bash
cargo test -p traffic-protocol-redis --lib observation
cargo test -p traffic-engine-recording --lib redis_observation
cargo test -p traffic-engine-e2e-run --lib primary_request_carries_observation
cargo test -p traffic-replay-runtime --lib redis_observation
```
