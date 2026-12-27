# Target timers

Use `brz_replay::tokio::time` at waits that can change observable I/O. Examples
include polling a dependency, flushing a batch, reconnecting in the background,
and expiring a lease before a write. Keep the Source duration, start point,
resource checks and cancellation condition in the business code. The same
call runs on Tokio in production and can follow the recording clock in Replay.
The SDK owns clock selection and the `BRZ_REPLAY_TIMER_SOCKET` environment lookup.

## Choose the call

| When the Source starts the wait | SDK call | Lifetime |
| --- | --- | --- |
| A delay starts now, such as retry backoff | `sleep(key, duration).await?` | One wait per retry |
| The deadline was established earlier, such as a batch flush after the first item | `sleep_until(key, at).await?` | Keep the original Tokio `Instant` across intervening work |
| Several reads or writes share an expiry, such as a held lease | `Deadline::until(site, Some(stream), at)` | Create one handle at acquisition and use it until release |

For `sleep` and `sleep_until`, construct a `TimerKey` with `case_id: "session"`
in managed Session Replay. Give the operation a stable `site`, a `stream`
identifying the logical worker or resource, and a one-based `occurrence` per
site and stream. Set `consumed_through` to the number of application inputs
already processed by that stream, or zero for a wait independent of input.
In a `select!` loop, pin the future once per logical wait. Dropping it cancels
the registration when the competing input wins.

For a shared deadline (`brz-replay` 0.1.3+), the SDK assigns occurrences.
Use `expired(caller_limit)` to check expiry and `timeout_at(caller_limit, operation)`
to guard individual operations. An earlier independent caller limit uses Tokio.
Dropping one operation keeps the shared deadline active. Release the handle or
call `cancel()` when the resource is released. `cancel()` restores the original
Tokio deadline for subsequent calls. A `None` stream selects a wall-clock
deadline. In controlled mode `remaining(limit)` can return `None` while the
remaining Source time is unknown. Handle SDK errors through the operation's
normal failure path.

## Find a recorded wait

For an assigned sequence, use `be-replay events --seq SEQ`. To find related
registrations and outcomes, run the following in the canonical Target.

```sh
be-replay events --recording-run-id "$RUN" --event-type source_timer --from-seq "$FROM"
```

Keep the same filters and pass `--after-seq` from `next_after_sequence` to
continue. Match `timer.context` (scope, task ID and operation ID), `site`,
`stream` and `occurrence` across `register` and `wake` or `cancel`. A timer
can finish after the primary response. An empty page alone cannot establish
that Source skipped the wait. Check the recording's instrumentation and
distinguish recorded transitions from inferred Target wakes.

## Review a managed recording

1. Replay learns from actual SDK registrations as they arrive. For a new wait,
   it uses the remaining duration and the Source clock to infer a wake position,
   or records the cancellation. After finalization, it keeps the verified
   prefix in `.traffic-e2e/local/timer-plans/<recording-id>/inferred.json`.
   Later attempts reuse those decisions and learn additional registrations.
2. At the first mismatch, `policy_review_required` can include `timer_review`
   when a recorded wake occurred at that sequence or while a recent request
   was stalled. Check the listed site, stream and occurrence against the
   Source I/O and Target call path. With concurrent workers, verify which
   task produced the request.
3. Report a missing SDK registration as a Target defect. For an incorrect
   wake, supply the exact observed row and the corrected Source boundary.
   Follow the coordinator action to verify that boundary after pending
   Case deliveries. The engine retains automatically learned decisions after a full
   pass. [Review receipt and examples](session-regression.md#review-automatic-strategies)

The engine saves approved corrections in the same recording directory as
`reviewed.yaml`. They take precedence over inferred entries for the same wait.
Both files stay local and out of Git. Submit recording-specific changes through
the review command. The stable SDK call site remains usable across recordings.

For a passive expiry such as a page cache, a reviewed site can set
`source_clock_only: true` in the tracked `.traffic-e2e/timer-policy.yaml`.
The recorded event clock then controls expiry during Replay even when an
unrelated request stalls. The site applies across recordings.

For an existing SDK checkpoint whose recording plan needs repair, update the
recording's local plan and deliver a `timer_plan_fix` receipt to the
coordinator. Provide the assignment, failed attempt, timer finding and your
checks against the Source boundaries. Replay binds the receipt to the effective
plan and verifies it on a fresh attempt. [Receipt fields](session-regression.md#recording-timer-plan-fix)

When two primary requests contend for an indistinguishable authentication
lookup, a checkpoint inside the handler runs after authentication. A recording's
`.traffic-e2e/local/session-dispatch.json` can hold the later primary before its
own verified Source authentication dependency. For example, use
`{"version":1,"recordings":{"RECORDING_ID":[{"primary":61437,"before_request":63866}]}}`.
Use the actual primary request and first required dependency sequences from
the recording. Replay retains the dispatch plan with each attempt.

When an existing timer or primary dispatch checkpoint can fix concurrent
request ordering, give the coordinator the Source evidence and recording-local
plan to use. A changed plan earns one `advance_required` on the same engine for
the failed sequence, with reason `timer_plan_changed` or
`primary_dispatch_plan_changed`. Follow that action and check whether Replay
crosses the failure. Submit `engine_gap` only when no actionable Target or
plan adjustment remains and the evidence shows which engine capability is
missing.
