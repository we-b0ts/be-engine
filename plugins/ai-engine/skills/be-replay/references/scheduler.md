# Match scheduled jobs

Use this guide for a `scheduler` event or a migration between queue frameworks.
The engine supplies recorded deliveries. Target runs the actual handler and all
business I/O. An ordinary process loop that sleeps and polls a business store
still uses [task context](source-target-integration.md) and [timers](target-timers.md).

## Identify the missing operation

From the canonical Target, set `RUN` and `SEQ` from the assignment. Inspect
the event locally. Even without `--payload`, raw events can contain private
arguments and results. Project only the evidence needed for diagnosis.

```bash
be-replay events --recording-run-id "$RUN" --seq "$SEQ" |
  jq '.events[] | select(.event_type == "scheduler") |
      {sequence, name: .job.name, owner: .job.context,
       action: (.job.action | del(.payload, .result))}'
```

For initial coverage, find scheduler sequences in the sealed journal once.
Inspect them in batches with repeated `--seq` options. Include registrations
that never fired. Use assigned sequences for later repairs.

```bash
awk -F '\t' '$3=="scheduler" {print $1}' \
  ".traffic-e2e/local/artifacts/recordings/$RUN/events.tsv"
```

Group by **job name** for implementation and **job ID plus attempt** for one
delivery. A submit belongs to the producer. Start and finish belong to the
worker delivery, with a fresh task ID. Follow its dependencies and any child
submissions through finish, including work after the HTTP response.

| Source event | What Target must do | First checks on a stall or mismatch |
| --- | --- | --- |
| `register` | Register the same periodic name, trigger and JSON payload once. | Check enabled names, interval in ms or cron expression and timezone. Check `null` versus `{}`. A startup ACK only confirms receipt. |
| First nonperiodic `submit` | Enqueue from the real API, startup code or parent handler. Target generates its own job ID. | Match name, Case and parent delivery. Compare JSON exactly and relative delay within 1,000 ms. Same-owner submissions of the same name are consumed in arrival order. |
| Periodic `submit` | Register the schedule and let the engine produce the tick. | A second Target tick can cause an unexpected submission. Leave local ticking off while the replay provider is active. |
| Retry `submit` | Return a retry outcome from the preceding attempt. The engine carries forward the job ID. | Check the previous attempt and its finish. Avoid submitting the retry twice. |
| `start` | Run a Worker that can claim the recorded kind. The claim supplies the job and payload. | Check worker startup, handler registration and free slots. Only explicit process backlog can start without a recorded submit. |
| `finish` | Return the actual outcome and successful result. | Check the last business dependency, context and errors, then compare status and JSON result. |
| `revoke` | The engine drops the queued attempt. | Distinguish queued revocation from an executing handler returning cancellation. |

## Wire the Target once

For Rust, use `brz-replay` 0.1.17 with the `scheduler` feature and a managed
Replay build with `BRZ_REPLAY_TIMER_SOCKET` set at compile time. The engine
injects the runtime sockets. Keep socket handling inside the SDK.

1. Create one `brz_replay::scheduler::ReplayJobs::from_environment()` in
   runtime startup. Share clones with the registry. Pass the same provider to
   all submitters, schedule registration and Worker. Fall back to the normal
   durable provider when `replay.provider()` returns `None`. Keep normal
   business lock providers in both modes.
2. Register schedules in both modes. Run the local scheduler tick only with
   the ordinary provider. Keep the Worker running. Use the current request
   context for API submissions and `brz_replay::context::run` for process
   startup submissions.
3. Scope the entire handler in the registry adapter, including creation of
   its future. The SDK binds the delivery before business I/O. For example,
   inside the registered closure returning a `brz_schedule::Result` use

   ```rust
   let id = ctx.job_id.clone();
   replay.scope(&id, async move { handler(ctx, payload).await }).await
   ```

In Wegent, inspect `backend-rs/job-runtime/src/{runtime,registry}.rs` before
adding hooks. Add handlers in the business registry. Check registered job
names, `SCHEDULED_TASKS_ENABLED` for registration and
`EMBEDDED_CELERY_ENABLED` for worker startup. Keep these changes scoped to
the verification deployment. A production handover is per job.

## Verify the repair

Check one complete delivery per affected kind. Verify business Redis locks,
cache access, SQL, HTTP and child job submissions under the correct owner.
A periodic worker may still need Redis. Only broker and result-store traffic
tagged by Source is observational. If Target emits queue polling commands,
check provider wiring before changing business code or rules.

Test ordinary and replay builds. Include the affected branch, such as concurrent
deliveries, a retry or an API that enqueues work. Report the checked sequences,
commit and remaining gaps in the [assigned handoff](session-regression.md#implementer-handoffs).
A fixture Worker verifies the adapter only. Full verification requires the
business handler. Broker durability, lease timing and queue deduplication need
separate tests.

## Record Source events

For Celery, follow Wegent's `backend/app/core/replay_scheduler.py` and
`replay_observation.py`. Install hooks only for recording.

- At Beat initialization record each actual schedule. Before publish, attach
  the run and producer context to the message. Record name, job ID, attempt,
  normalized payload and delay. Mark only Beat ticks periodic. Invalidate
  capture on final publish failure.
- Enter a fresh task scope before recording start. Preserve the caller's Case
  and parent, or use process scope for periodic work. Record the path
  `scheduler/<delivery-task-uuid>`. The provider receives that token from
  Replay and binds the same path. The ledger displays `schedule=<name>/<seq>`
  using the global Start sequence. Never synthesize the token or count local
  invocations. Record finish before restoring context.
  Observe retries and queued revocations. Reserve backlog for proven older
  work. Missing current-run ownership is a capture defect.
- Send acknowledged `scheduler <JSON>\n` frames on the Source timer socket
  in execution order. See the engine's `model/src/observation/scheduler.rs`.
  Mark only dedicated broker and result-store connections with the final
  `scheduler` argument on every Redis `REPLAY.META` prefix. Never classify
  by host, key pattern or worker thread.
- Confirm the sealed trace contains logical jobs, delivery paths and ordinary
  business dependencies. If it contains only broker traffic, repair Source and
  record again. Ownership corrections in `regression.yaml` cannot synthesize
  missing jobs, payloads or outcomes.
