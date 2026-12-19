# Replay timers

A Replay timer lets fast mode shorten a specific wait in Target while preserving
the dependencies and input order of a recorded Case. Target uses the independent
[brz-replay SDK](https://github.com/we-breeze/replay) at the same call site in
both environments. Add the ordinary Cargo dependency:

```toml
[dependencies]
brz-replay = "0.1.3"
```

The build environment chooses behavior. Leave `BRZ_REPLAY_TIMER_SOCKET` unset
for normal development and production builds. Those binaries always use
`tokio::time::sleep_until` with the original deadline. Setting the variable
during a Replay build compiles in the timer protocol, using its value as the
default socket address. For a Replay binary, a runtime value can override that
address. Managed Session Replay enables the socket even when the project
has no timer plan. The SDK registers the remaining duration for each wait.

For Target API selection, cancellation and shared deadlines, see
[Target timers](../plugins/ai-engine/skills/be-replay/references/target-timers.md).

## Session clock

When Source records a named wait, its registration and either wake or
cancellation occupy their own positions in the sealed session timeline.
The recorder acknowledges the sequence before Source continues. Each event
has the same timer operation ID and Source task ID. Request-owned timers
also carry the injected API case ID.

Target registers the same wait site, stable stream and occurrence through
the SDK. Replay checks registration at its recorded sequence, releases
the wait at its recorded wake sequence, or waits for Target to drop the
wait at a cancellation sequence. A background worker's stream can use
its business identity. A request-owned wait uses the recorded case ID
as its scope. Use `brz_replay::request_sleep!` at a request-owned wait
site when the HTTP framework propagates the context into the task,
including response body producers. When a request-owned wait has no
recorded timer, it keeps its Tokio deadline.
The runtime uses recorded events ahead of inferred timer
decisions. The normal MySQL, Redis and HTTP checks still follow the
recorded timeline.

An independently matched Fast Replay read can deliver its recorded response
across a timer registration or a process wake. The timer and the read receipts
still commit in Source order. Request-owned wakes and cancellations retain
their event barriers.

For waits without recorded transitions, the session clock can infer
the wake position.

In a fast Session, an inferred wait uses the Source events immediately before
and after its SDK registration. Replay adds the remaining duration to both
event times, then extends each end of the interval by 10 ms. When Replay
advances normally, it wakes the Target at the predicted deadline, constrained
to the interval. Dropping the wait cancels it. The report retains recent
`optimistic_timer_wakes` with the registration sequence, duration, wake window
and actual wake sequence.
For the complete registration and wake timeline, enable
`traffic_replay_runtime::replay::timers::optimistic=debug` in `RUST_LOG`
for a diagnostic run.
When Replay is waiting for a Target dependency request or primary HTTP response,
an inferred timer can wake once the lower bound is reached. The clock starts from
the current Source event and includes elapsed wall time while that event remains
pending. The report records the elapsed part as `stalled_request_micros`.
Replay verifies the actual Target request or response at the same sequence. A
reviewed `not_before` boundary always requires the recorded event. A reviewed
`source_clock_only` site advances its deadline only with the Source event clock.
Older SDKs supply a Tokio deadline for unplanned waits and can still reuse an
existing recorded wake sequence.

## Reuse decisions for one recording

Managed Replay writes each newly observed timer decision to the private
`replay-report-inferred-timers.jsonl` alongside the attempt report. After
finalization it merges decisions from the verified prefix into
`.traffic-e2e/local/timer-plans/<recording-id>/inferred.json`. A cancelled
wait records the surrounding Source positions. Failed and uncommitted
boundaries stay available as diagnostic evidence. A second run looks up the
saved interval by site, stream and occurrence. For an older cached `wake_at`, the
current registration supplies the interval and a verified wake upgrades the
cache. Each new occurrence uses the Source clock. The recording epoch prevents
reusing a plan if a different recording is installed under the same name.

When the analyst finds an incorrect wake position, submit the observed row,
its corrected sequence and a short explanation in the current policy review
via `be-replay plan --findings`. The coordinator validates the evidence and
writes `.traffic-e2e/local/timer-plans/<recording-id>/reviewed.yaml`.
This recording-local change qualifies the next run directly. Commit Target
code changes when adding instrumentation for a missing wait.
A saved correction uses the recording seq and the SDK's consumed input count:

```yaml
version: 1
learned:
  - {site: cache.expiry, stream: worker, occurrence: 2, consumed_through: 0, wake_at: 308}
  - site: cache.cleanup_after_request
    stream: "255"
    occurrence: 1
    consumed_through: 0
    cancelled: {after_seq: 309, before_seq: 312}
```

Each attempt saves its effective input as `replay-timer-plan.json` beside the
report. Its `inferred` entries retain the observed `wake_at` and `wake_window`.
Recording-specific corrections supply an exact sequence or cancellation boundary
under `learned` and take precedence for that wait. Reusable timing adjustments
are configured per site as described below.

When the Target analyst establishes a repeatable timing difference, commit
the correction to `.traffic-e2e/timer-policy.yaml`. A site can adjust the
Source deadline with a signed millisecond offset. Use `source_clock_only`
for a cache expiration that changes the result of later I/O. A request-scoped timer
using the injected primary request sequence as its stream may also set a
lower bound just after that request completes or is cancelled:

```yaml
version: 1
sites:
  cache.expiry:
    source_clock_only: true
  poll.retry:
    offset_ms: 20
  cache.cleanup_after_request:
    not_before: primary_completion
  socketio.acknowledgement:
    case_clock: true
```

Use `case_clock` for a request-owned wait that should follow the Source clock
when its recording has no explicit timer event. This lets an acknowledgement
win even if Replay spent wall time on a different Case. When Replay cannot
advance, only that Case's own primary response can move its timer forward.
The inferred wake is recalculated on each attempt. Recorded timer events still
take precedence.

Each recording supplies its own request boundaries. A recording-specific
explicit checkpoint takes precedence. At the Source stop signal, business
matching ends and the Target uses its shutdown lifecycle.

For the managed Target container, build with its fixed in-container path:

```bash
BRZ_REPLAY_TIMER_SOCKET=/traffic-e2e/replay/timer.sock cargo build --release
```

## Plan a Case

Choose a wait site and a logical stream identity that Target can report. Count
the wait's occurrences from one for that site and stream. Use the application's
last processed input ordinal for `consumed_through`, or zero when the wait has
no preceding input. An SSE frame is application input after parsing and
handling. A network read or write receipt alone cannot establish that position.

Create a JSON plan that binds the wait to the **event sequence number of the
first recorded dependency request** the wait enables. Use a Case with a granular
event sequence and select an occurrence whose preceding input and later input
have distinct recorded delivery boundaries. A command name or timestamp alone
cannot identify the wait. The original Source evidence stays unchanged.

```json
{
  "cases": {
    "case-id": [
      {
        "site": "stream.flush",
        "stream": "response-1",
        "occurrence": 1,
        "consumed_through": 3,
        "before_request": 42
      }
    ]
  }
}
```

Replay validates that each anchor is a request in that Case's prepared sequence.
It wakes the registered wait when the sequence reaches the request. The SDK
returns from the wait and reports completion through the timer socket. Replay
then admits the actual matching request. Later recorded events continue to
follow the existing sequence, including any separate reply delivery receipts.
Reports expose `timer_events` for registration, wake, completion and
cancellation, with offsets from Case activation. Losing the timer socket or the
active Case invalidates the wait. A planned request stays gated if its wait was
cancelled before completing.

A zero-duration SDK wait can act as a recording-specific checkpoint. A
`before_request` entry wakes the selected stream when that recorded request is
due. With an unplanned zero-duration wait and no reviewed delay or saved wake
window, the SDK can proceed immediately.

## Verify a cancelled Session wait

Use `cancel_before_event` with the Source sequence of the completed primary
response when a competing input cancelled the wait. Replay holds the registered
wait until Target drops it. It delivers other Source events in order and
checks the cancellation when committing the verified response. A wait that
was never polled can be absent when the competing input wins first. Closing
the scope or timing out while the wait is still registered fails the check.

An optional recording-specific checkpoint can bind a periodic wait to the
first request of its iteration. Business timer obligations apply before
`stop`. Shutdown checkpoints from older plans do not extend business matching.

Managed Session runs add `x-traffic-e2e-source-sequence` to
each primary HTTP request. A Target timer site can use that header value as
its stream identity and count wait occurrences from one within the request.

## Run Replay

For a locally launched Target, use a dedicated socket in a private directory.
Pass its absolute path as `BRZ_REPLAY_TIMER_SOCKET` to Target:

```bash
traffic-e2e replay --no-intercept --stream-timing fast \
  --timer-plan timers.json --timer-socket /tmp/replay-run/timers.sock CASE_DIR
```

For a managed Session, save the plan in
`.traffic-e2e/local/timer-plan-<recording-id>.json` under the Target root.
`be-replay run` selects the active recording's plan. To supply a different
file, set `TRAFFIC_E2E_REPLAY_TIMER_PLAN` to an absolute path or a path relative
to the Target root. The runner freezes the selected bytes, records their SHA-256
fingerprint and mounts the dedicated timer socket into the Target container
as `BRZ_REPLAY_TIMER_SOCKET`. When a failed sequence has a reported engine
gap, a change to the plan allows Replay to verify the gap on the same engine
and Target code. The coordinator can start that retry before reviewing the
older attempt's inferred strategies. If the retry fails later, its matched
prefix verifies the earlier gap. Outstanding Target repairs still require
their own delivery. A passing attempt also requires the same plan at delivery.

Direct Session Replay uses `traffic-e2e replay --session-events` with
`--timer-socket` and an optional `--timer-plan`. A Session plan uses `cases.session` for
the scope. See [Source session regression](session-regression.md).

Target passes the active Case ID, site, stream, occurrence and consumed ordinal
to `brz_replay::tokio::time::sleep_until`. Keep one pinned Future per logical
wait when using `tokio::select!`. Standalone Case workflows retain Tokio
deadlines for waits outside their explicit plan.

Strict Replay still requires every recorded APPEND, EXPIRE and GET to match.
Combining writes, dropping a poll round or changing the order remains visible
to normal matching. Use this feature with providers that can replay the
recorded sequence. The built-in finite HTTP provider currently rejects SSE
dependency recordings.

### Stream consumption before a reviewed wake

A successful wire write does not prove the Target has processed a stream
fragment. When the protected Target observation is an exact prefix of the
recorded batch, first check the final fragment and the next fragment. Put
the reviewed `wake_at` after the last intended fragment and before the next.
Use a real event sequence from the recording. Sequence numbers may have gaps, so do not assume the next event is at `seq + 1`.
An explicit learned wake can also specify `settle_ms` (0–255, default 0)
to keep the frontier gated briefly before notifying the SDK. This provides
scheduling time, not a consumption guarantee. It does not change byte
comparison. Inference and cancellations reject this option.
