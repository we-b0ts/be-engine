# Recording operations and recovery

Check the [engine notification route](engine-notification.md) before launch.
Ask the user if none is established.

Before starting, [audit Source and plan probes](source-recording.md).

Trace [generated inputs](generated-inputs.md) before capture or when an ID,
time, signature or derived value differs.

For new instrumentation or old ownership corrections, start with
[Source events and Target bindings](source-target-integration.md).

The deployment caller owns the `traffic-e2e record` process and container.
When both runs share host networking and interception rules, finish recording
and cleanup before launching Replay. A recorder exiting during Replay can
remove the active redirects. Use separate network namespaces or hosts for
concurrent runs.
Place the completed run in the initialized Target's
`.traffic-e2e/local/artifacts/recordings/<run-id>/` directory. Preserve the
entire sealed tree, including `dependency-manifest.json`, `events.tsv`, the
network manifest, indexes, and payload segments. Encrypted headers require
the matching private key at `.traffic-e2e/local/secrets/traffic-e2e-enc.sec`.
Keep the key outside the Target process and preserve its private permissions.
For delegated analysis, use the Source repository and revision supplied by
the recording owner with that recording.

Recorder captures concurrent ingress and dependencies on one Source timeline
from launch through exit. The recording caller selects ingress through the
HTTP gateway rules. Recorder opens ingress at readiness. Optional coordination
Redis handles discovery and ingress reservations. On normal shutdown, Recorder
closes admission and gives active ingress up to 15 seconds to finish.
Remaining active requests receive an `engine_shutdown` cancellation before
Recorder stops Source and seals the run.

New recordings default the Source's `PYTHONHASHSEED` to `1`. The recorder
records the selected fixed seed in the sealed dependency manifest and managed
Replay passes it to the Target process. The Source owner can supply a
different numeric seed with `PYTHONHASHSEED` or `--python-hash-seed`.

Keep ingress paths verbatim, including trailing slashes and repeated
separators. A recorded 404 is normal assertion evidence. HTTP/1.1 WebSocket ingress
uses the same GET selection and Case as the opening handshake. Preserve the
Case context for the entire connection, including background callbacks.
After a 101, check binary/text messages and close code and reason in both
directions. Treat frame payloads, display contents and URI tickets as sensitive.
A refused upgrade follows ordinary HTTP comparison. Other selected upgrades,
CONNECT, and request trailers fail capture. Ordinary response streams and
response trailers have recorded events.

For a WebSocket **dependency**, instrument the outgoing handshake on Source
and Target with the usual `x-traffic-e2e-request-meta` header. Use the opening
Case or named task context. A reconnect is a new operation. Keep compression
off and preserve authentication and offered subprotocols. Recorder removes
the metadata before forwarding. Do not record generated values for WebSocket
keys or masks. Replay computes its own handshake response and checks the
Target's messages in sequence. For a mismatch, inspect the 101 exchange's
stream chunk at the reported part (1-based), its direction, opcode, payload
and first close. See the engine repository’s `docs/session-regression.md`
for wire encoding and limits.

## Choose coverage

1. Check readiness, seal, capture failures and the deployed Source revision.
   After adding observations, rebuild and recreate the recorder container.
   Check the first affected Case or job for the new events before collecting
   more batches. A new image tag alone leaves an existing container unchanged.
2. For a complete recording, run full Replay. If a site is missing, estimate
   affected owners and occurrences across the batch first. Use the
   [correction guide](generated-inputs.md#recover-an-omitted-case-input-in-a-sealed-recording)
   for isolated proven gaps. For recurring omissions, inspect one full Case per
   method and pattern and re-record unless the caller requests recovery.
3. If capture failed before readiness, diagnose startup. For a readable
   incomplete session with a proven first unsafe admission, use a private
   copy and set `coverage.replay_stop_before` in its dependency manifest to
   that admission seq. Trace a late error back to the request and check for
   earlier gaps. Preserve completeness flags, events and checksums. Resolve
   earlier failures normally. Only `partial Replay reached excluded Source
   sequence` confirms the diagnostic boundary. Report the verified prefix,
   completed Cases and excluded tail separately. Never count it as a PASS.

Keep recording-specific evidence local. For an omitted cache key, recover
the entire proven operation history with `missing_cache_operations`. For a
missing direct HTTP exchange, require explicit approval and independent
Source evidence of the request and minimal reply between consecutive HTTP
anchors in the same Case. Mark `missing_http_exchanges` as derived and disclose
it separately. Never infer success from what Target needs to proceed.

## Recorder exited early

1. Preserve the failed run and container logs before replacing anything. Check
   `docker inspect --format '{{json .State}}' CONTAINER` for exit status, OOM
   and start/finish times. Scope `docker logs --timestamps --since START CONTAINER`
   to that launch. Check disk space, scheduled stops and `recording-run.json`
   (status, completion reason, capture failures). Keep raw logs and payloads private.
2. Find when admission closed and the first failure that caused it. The final
   error can be printed after shutdown. Separate later disconnects and cancelled
   tasks from that first cause. Align Source and Recorder timestamps to UTC.
   Inspect the last relevant request, task and dependencies in `events.tsv`
   (seq, elapsed microseconds, event kind). Use the run start as the time origin.
   A failed capture may have no sealed index or seq for the missing event.
3. Pick the fix from the evidence.
   - **Missing metadata** on a decoded request. Trace the Case or process task
     across callbacks, thread pools and client creation. Bind the missing context.
   - **Source timer event timed out**. Recorder allows five seconds after accepting
     a Unix connection to read a complete frame, record it and acknowledge its seq.
     This covers scheduler events too. Check the Source stack for connect, write
     or ACK wait. Look for an event-loop gap across unrelated requests. If Source
     sent the frame promptly, check collector load, writer backlog and disk latency.
     Without a decoded frame, avoid guessing the owner from the last seq.
   - **WebSocket size error**. Distinguish a single frame or reassembled message
     (up to 64 MiB) from a duplex dependency transcript (1 GiB). Raising the HTTP
     body limit cannot extend the transcript budget. Check duration and bytes.
   - **Startup or infrastructure failure**. Check readiness, port conflicts,
     Redis registration, resource limits and the first Source exception.
   - **HTTP timeout or late response**. Correlate the Source exception, its
     connection close, the upstream result and the recorded terminal on the
     same operation. A late upstream 200 cannot prove Source received it.
     Check direct IP clients, proxy bypass and cancellation propagation.
     If the adapter skipped a send, fix Source. If Recorder saw the close
     and attributed a later response to Source incorrectly, preserve the
     timeline for an engine fix. Do not add retries to generate evidence.
   - **Incomplete MySQL result**. Locate the request on its connection,
     row prefix, last packet, any server error and the first close. Check
     whether Source cancelled a streaming read or the recorder lost data.
     Preserve genuine interrupted reads and original errors. Never append
     a success terminator. For unexplained loss bound coverage before the
     unsafe admission or re-record after repairing capture.
   - **Unexpected Redis volume**. Trace the issuing connection and job.
     Check [scheduler tagging](scheduler.md#record-source-events) for
     transport traffic. Keep the handler's business reads and writes visible.
   - **Recorder capability gap**. [Notify the engine maintainer](engine-notification.md#report-a-capability-gap)
     with the first failure and reproducible trigger. Verify the supplied build.
4. Fix the responsible component. Rebuild, verify the running image and admission
   policy, then reproduce the trigger alongside an independent timer. Check timer
   progress, ownership and successful sealing before using the new batch for Replay.
   Avoid hiding a capture gap with a Replay rule or a longer timeout.

Example: a VNC revocation timer failed in `open_unix_connection`. Concurrent
API logs paused for 15.65 seconds while 26 sequential GitLab pages completed.
An async handler called synchronous HTTP in a loop. Await the async client or
offload blocking I/O with `asyncio.to_thread`, retaining context, page order,
authentication retries and timeouts. Test that another coroutine progresses
during the wait. The timer stack identified the affected task, while the
dependency timeline identified the blocking work.

## Scheduled jobs

For a queue framework migration, [record logical job events](scheduler.md#record-source-events)
and verify that business dependencies still carry their owners.

## Local cache

1. Locate the Source cache used by the selected requests. Check whether a hit,
   miss, refresh, or invalidation changes a dependency call or the response.
   Where it does, instrument the cache before recording. Keep the key, TTL,
   loader, and coalescing behavior intact.
2. Emit one `local_cache` observation with phase `complete` for each lookup
   (`hit` or `miss`), successful write, and explicit invalidation. Include the
   request or process scope, task and operation IDs, the stable cache name,
   lifetime instance ID, and SHA-256 digest of the canonical UTF-8 key. Use the
   same key encoding in both implementations. Record TTL in milliseconds on
   writes and whether each miss joined an in-flight load. Emit under the same
   ordering as the cache, including shared keys across requests. Omit cached
   values and raw keys. Lazy expiry is captured by the resulting miss. Record
   active expiry as an invalidation when it triggers observable work.
3. Build the instrumented Source and an engine that accepts the cache schema.
   Record traffic and verify lookup and write evidence for the affected path in
   `source-observations.jsonl`. Preserve it with the sealed recording. Record
   again when the existing capture lacks the cache events needed for Replay.

## Start Replay

Use the exact 14-digit recording ID when starting the approved round with
`be-replay run --user-confirm --recording-run-id ID`. For missing or incomplete
evidence, obtain a sealed external recording. The work branch retains its
recording across Target repairs. Start a new round when Source workload or
capture needs change. See [Source Session regression](session-regression.md).
