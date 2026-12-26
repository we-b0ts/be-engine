# Source session regression

`traffic-e2e record` captures a globally ordered Source session. Set HTTP
gateway rules before recording to select the ingress workload. The session
includes startup and background traffic at the configured capture points.
Recorder opens ingress at application readiness while already admitted I/O
continues on the same sequence.

Stop the recorder normally to seal the recording. Keep its
`dependency-manifest.json` and the full recording tree together. One
`events.tsv` lists startup, primary HTTP, dependency exchanges, notifications
and shutdown in increasing Source sequence. The first three columns are
`seq`, `offset_us` and the event kind. Sequences can have gaps. An HTTP
response refers to the sequence of its primary request.

Recorder counts all Source timer transitions in `session-summary.json` as
`source_timer_rows`. A sealed zero lets Replay skip the startup timer scan.
Otherwise Replay indexes the transitions incrementally before Target starts.
The streaming reader checks the count again. For a partial recording it stops
at `replay_stop_before` and leaves registrations open at that boundary, even
if the corresponding wake occurs later in the recording.

For a WebSocket GET, Recorder marks the primary request with
`_session_websocket` and negotiates uncompressed RFC 6455 on HTTP/1.1.
A refusal remains an HTTP response. After a 101, each `primary_response_part`
stores one unmasked application message in either direction. The first byte
encodes the opcode (1 text, 2 binary, 8 close) and bit 7 identifies a client
input. The remaining bytes contain the complete payload, including the
big-endian close code when present. Frame fragmentation, random mask keys
and hop-local ping/pong traffic do not affect the message sequence.

Replay checks the upgrade challenge and negotiated subprotocol, sends client
inputs at their Source sequences, and compares Target message type and
payload exactly. The body limit applies per message. Each message has its
own progress timeout. Normal completion requires the server close. Recorder
holds the ingress reservation through the connection, and shutdown cancels
open sockets at their recorded boundary. Keep messages and ticket-bearing
URIs private, as they can contain screen contents or credentials.

For an outgoing WS or WSS dependency, the HTTP/1.1 opening GET carries the
same request metadata as any other dependency. The fake-IP gateway and HTTP
proxy strip that metadata before forwarding. A successful 101 is one owned
HTTP exchange. Its version-2 response stream indexes the same directional
message encoding as ingress, one part per message through the first close.
Recorder answers keepalives and close acknowledgements on each hop. The
aggregate tagged stream must fit `recording.max_body_bytes`. An unexpected
disconnect fails capture. Only a proven Source exit can seal a flushed prefix.

Replay generates the accept challenge from the Target nonce, delivers device
messages and requires exact Target messages before advancing their receipts.
Each expected Target input, including a reply to a device close, has a 30 s
deadline. WS payloads are private binary evidence. WSS uses normal HTTP TLS
verification and the replay CA.

Body references name a segment, byte offset and length under `payload/`.
Structured dependency requests and responses each have one `fields-path:`
reference. Embedded binary values remain raw segment slices. Exact protocol
responses such as MySQL zero OK, Redis RESP2 `+OK` and Redis RESP2 null bulk use
`const:` references to a shared response in the sealed dependency term table.
Session dependency rows encode capture phase and default ownership, effect
index and empty Case links in the existing `d=` metadata field.
The `t=` tuple gives the capture clock as a nanosecond offset from the term
table's UTC anchor, followed by request-start and protocol timestamp offsets
relative to that capture clock. A dash leaves the corresponding field outside
the tuple. The monotonic `offset_us` column still drives event ordering.
Recorder publishes `session-summary.live.json` periodically and seals the
final route counts, first request sequences, and capture totals in
`session-summary.json`. Successful TCP connects with no exchange contribute to
connection counts. Observations used for protocol diagnosis remain available
in `observations.tsv`. The Recorder also seals the MySQL driver and transaction
decisions derived from the facts collected as exchanges were recorded.

Replay checks the size of sealed local inputs when opening them and fills a
rolling window in Source sequence order. Notifications carry their payload
reference before the wire output begins. Ordinary exchanges put their semantic record on the same
timeline when capture completes. A forward reader can look ahead to that row
when Replay reaches its admission, using a temporary file for displaced records
that exceed the in-memory window. Redis notifications and primary HTTP chunks
can use raw bytes through the segment reader. Treat sealed files as read-only
throughout Replay.
During shutdown, the recorder closes admission and gives active ingress up to
15 seconds to finish. It records `primary_cancel` with reason `engine_shutdown`
for each remaining request and disconnects it before stopping Source. Replay
disconnects the corresponding Target request at that event's sequence.

When the recording gateway loses its upstream request before Source headers,
it records `primary_cancel` with reason `source_request_failed`. That sequence
ends response verification for the exchange. If a recording-local primary
dispatch checkpoint follows the cancellation, Replay drops the deferred request
before it reaches Target. Otherwise Replay drains the Target response in the
background so the handler can finish and its recorded dependencies can still
match in order.

`Stop` marks the end of business verification. Replay sends the Target its
stop request and excludes subsequent requests, writes, notifications and
primary responses from matching. Pending generated inputs received strictly
after Stop are cleanup observations. Replay validates their frames and seal
but does not require their consumption. Inputs at or before Stop and inputs
without a receipt timestamp remain mandatory.
The 15-second Source SIGTERM grace period
is a process cleanup budget.
If Source outlasts the deadline, Recorder can finish cleanup with SIGKILL.
It records the raw exit status and the verified Recorder-forced disposition.
Recording completeness still depends on the live capture ledger and the normal
seal checks. Replay still observes the Target process exit and accepts a
Target that completes a recorder-forced Source stop with status 0 or 143.
If an outbound HTTP response is still streaming when Recorder closes the
retained connection after Source exit, the recorder seals the response prefix
only when all captured headers and chunks were flushed. Replay delivers that
prefix at its recorded sequences and leaves the HTTP stream open until the
recorded stop. Outstanding capture failures make the final `recording-run.json`
report `failed` and include the sealed capture failure count.
If Source exits while an outbound HTTP request is still waiting for a response,
Replay matches any pre-stop request and ends business verification at Stop.
For an outbound HTTP stream cancelled by Source during the run, Recorder retains
the headers and chunks with successful flush receipts. A downstream reset, or
a downstream write-half EOF corroborated by a failed write, supplies the
cancellation boundary. Replay delivers that prefix and observes the Target
client close before advancing. If the Target closes during an already started
response with a recorded client termination, Replay resolves the remaining
dependency parts as cancelled and still checks the recorded primary response
prefix. If the upstream has already reached HTTP EOF,
the downstream HTTP writer still has to flush the response end. A proven
client cancellation before that flush retains only the delivered prefix.
For a buffered response that starts after a Source write-half FIN, Recorder
checks TCP acknowledgments before committing delivery. A confirmed close with
zero acknowledged response bytes establishes cancellation at the earlier FIN. Replay
waits for the corresponding Target client close without emitting response
headers. An ambiguous delivery fails recording with the affected dependency.
Dependency outputs can wait for their recorded position while other events
advance. The Session uses `project.replay.case_no_progress_timeout_ms` for
stalls in the global sequence.

For a primary HTTP exchange, `project.replay.request_timeout_allowance_seconds`
bounds the cumulative time spent waiting for its recorded response events.
The exchange can remain open while the engine delivers other sequences.
Readiness probes and recorded HTTP timeout cancellations measure their deadline
from request dispatch.
After Session ingress drains, Recorder stops admitting new Redis Pub/Sub pushes.
It consumes each declined frame without forwarding it. Previously admitted
pushes and command replies, including cleanup traffic, still require receipts.
A server notification stays available as capture evidence if its peer connection
closes before any bytes are written. Replay schedules only delivered
notifications. A partial notification write leaves the capture incomplete.
Protocol adapters handle canonical transport maintenance locally. Replay
validates the evidence for driver setup or cleanup before omitting the
corresponding recorded exchanges from the required sequence.

Place the complete recording under
`.traffic-e2e/local/artifacts/recordings/<run-id>/` in the Target repository.
Initialize the Target once with `be-replay init`. Start with `status` on
`project.delivery.pr_base`, usually `dev-migration`. After the caller approves
a new round, pass the exact 14-digit recording ID to the confirmed command.

Source tasks can declare a stable path at start. A named child appends its
relative name to the enclosing path. The Target registers its full path and
local task ID before issuing dependency requests. Replay binds the two IDs by
path within the same Case or process scope. Paths must uniquely identify tasks
within that scope for the recording. Use a stable instance key for siblings.

### Decide whether to reuse a recording

Fix missing Source instrumentation first. A bounded set of evidence-backed
seq corrections (on the order of ten) is reasonable. If corrections scale
with the number of requests, stop backfilling. Use the old batch to verify
one complete Case per API, including dependencies and post-response work.
Report sample results and open gaps, then run full Replay on a fresh recording
with the events present. Only full passes count toward regression targets.
See [generated inputs](../plugins/ai-engine/skills/be-replay/references/generated-inputs.md#recover-an-omitted-case-input-in-a-sealed-recording).

Use `.traffic-e2e/regression.yaml` for corrections to one sealed recording:

```yaml
version: 1
recordings:
  "20261123161021":
    task_paths:
      - path: background/channel:42
        source_task_id: 40a14b78-58f9-4317-a9ce-3e8eb7ae16eb
    task_ownership:
      - source_task_id: 82c4a078-070e-4647-b482-0e24ee8fde76
        case_request_seq: 120
    dependency_ownership:
      - case_request_seq: 120
        dependency_seqs: [128, 131]
```

For a missing generated input on a named child of a Case, supply both
`case_request_seq` and `source_task_id`. A task ID alone selects process scope.

If an older recording lacks all observations for a cache key, use
`missing_cache_operations` only when the Case evidence establishes the
operations. Each row includes `case_request_seq`, a distinct `evidence_seq`
in that Case, the cache `name`, the `key_sha256` digest of the canonical JSON
key, and an `operation` such as `{kind: miss, joined_inflight: false}` or
`{kind: write, ttl_ms: 30000}`. Supply the whole key history in evidence
order. Replay refuses overrides for keys with native observations. The
application still computes cached values. Document inferred operations
and record native events for future sessions.

Use `task_paths` when Source captured the task ID before named tasks were
available. For an already attributed Case task, include `case_request_seq`.
Use `task_ownership` when a declared process task's dependencies all belong to
one Case. Use `dependency_ownership` when only the listed admission sequences
belong to the Case, such as a thread that recorded using a shared fallback ID.
Each correction uses one selector and preserves the recorded task ID.
Replay freezes the resolved ownership in
`reports/replay-dependency-ownership.json` and applies it before indexing the
requests. The Source recording stays read-only.

For a sealed recording that missed one direct IPv4 HTTP call, use
`missing_http_exchanges` only when other Source evidence establishes the
request and a minimal JSON reply. Keep the plan local with mode 0600. Correct
the recording path separately for future batches. For example, under the
recording ID in the same file add

```yaml
    missing_http_exchanges:
      - case_request_seq: 120
        after_response_seq: 134
        before_request_seq: 145
        provenance: derived
        request:
          authority: "192.0.2.7:8080"
          method: POST
          path: /probe
          headers: {content-type: application/json}
          body: '{"key":"example"}'
        response:
          status: 200
          body: '{"exists":true}'
```

Use the previous HTTP dependency result seq and the next HTTP admission seq.
Replay checks both are consecutive for the same Case. Only the Replay UID's
TCP traffic to that address and port is redirected. A recorded destination
takes precedence and a conflicting correction fails. The engine checks the
Case ID, sequence interval, method, Host including port, path including query,
configured headers and exact body bytes. This supports one plain HTTP/1.1
exchange per gap. Missing or repeated delivery fails verification. The session
report lists `derived_http_exchanges` separately with both anchors and the
claim and delivery state. Disclose these derived responses in the handoff.

Before the first attempt, select the earliest request for each HTTP method
and resolved catalog pattern. Check the complete Case, including the primary
response or cancellation, linked dependencies, observed timers and work after
the response through Source Stop. Require the primary request last or together
with all members. Run focused Target tests for each implementation.

At a stop, use the failed event and retained deferred differences. Resolve
the owning Case or process task using recorded identities and frozen ownership
corrections. Route known owners directly. Request analysis only for unresolved
ownership or a separate review action. Use `failure.queries` for available
evidence and `task.guide` for the assignment. Check the earliest divergence
and remaining members together. No elapsed-time interval selects work.

Normal Replay requires all assigned deliveries. An eligible new engine can
run once with deliveries still pending. `status` publishes the optional
`session.attempts` counter without reading previous attempts.

```sh
be-replay --target-root /absolute/target status --recording-run-id 20261123161021
be-replay --target-root /absolute/target run --user-confirm --recording-run-id 20261123161021
be-replay --target-root /absolute/target status
```

The confirmed `run` creates a `codex/replay/YYYYMMDD-N` work branch and
selects the recording. For uncatalogued API paths, the engine asks the
coordinator to dispatch an Issue Analyst. After the coordinator submits the
analyst's grouping and `plan` writes `.traffic-e2e/apis.yaml`, commit the
catalog and follow `status` to dispatch the implementation groups.
The first `advance_required` follows delivery and integration of initial work.
On a named work branch, `switch-recording-id` changes the active
recording in the current checkout.

```sh
be-replay --target-root /absolute/target switch-recording-id 20261125113932
be-replay --target-root /absolute/target status
```

Plain `run` and `status` use the active recording. Switching back restores
that branch's run key, attempts and assignments for the selected recording.
Switching recordings clears delegated-role and implementer registrations.
The branch retains its catalog and API implementation backlog across recording
changes. Each new attempt replays from Source launch.

Managed Replay sends the sealed primary request's UTC timestamp in
`x-traffic-e2e-source-timestamp` when available. A Target with Replay enabled
can use this timestamp to evaluate the validity of stored state at that
request's Source time.

`status --recording-run-id ID` previews a different recording and provides
the command to select it. To inspect a specific earlier attempt, supply
`status --attempt-id UUID` with its recording ID and run key when needed to
select the history.
The response includes `recording_id`, `state`, `phase`, `progress`, `session`,
`failure` when available, and `action`. Attempt states are `not_started`,
`running`, `interrupted`, `failed` and `passed`.
Current-round status uses `candidate_changed` when a pass covers older Target
code or inputs or when a different commit supersedes a failure without a
reviewed repair. `session.attempt_id` identifies the attempt. `session` can
also include its Target commit and `engine_revision`. The top-level
`engine_revision` identifies the current CLI. `failure` can give `seq`,
a `reason` and its origin. Expanded status adds the expected event and Target observation when available.
`action` contains the next required step. `action.command` gives an available
`be-replay` invocation. `command_after_approval` requires caller approval.
`action.query` reads supporting state. Pass the task query to the assigned role. Historical attempts have `action: null`.

The first `be-replay task TASK_ID` result includes an implementer's guide.
Read `task.api_cases`, then execute `task.next_cases` with `be-replay`
until absent. Each page has up to 32 rows and 256 related Source positions.
Merge slices of a single `request_seq` by `finding_offset` through
`finding_count`. `task.api_case_count` counts distinct requests across
all pages. Later pages omit the guide and failure evidence. A change of
recording, round, attempt, assignment, Case index or pending Case set
invalidates the cursor. Read the current task again to resume. Use
`sequences --assignment-id UUID` for the full list of assigned events.

When Replay has deferred differences, `findings.query` reads all retained
locations for that attempt. `task.guide.findings` limits them to one active
assignment. Run each argument array with `be-replay`. A bare `be-replay findings`
selects the business attempt used for the current handoff even after a newer
setup failure. To inspect specific positions, use e.g.
`be-replay findings --seq 11 --seq 24 --limit 10`. The default page size is 50
and the maximum is 200. Follow `next` unchanged. The page cursor is bound to
the recording, run, attempt, assignment and selected sequence set. Start
from the pinned query when changing filters. Refresh a stale assignment
from its task. Reads leave the action cursor and the active recording alone.

`attempt_findings` counts the whole attempt, including omitted rows.
Each stream retains up to 16,384 rows and 16 MiB. Space is reserved for
one row at each of the first 4,096 distinct failing Source sequences in
publication order. Additional fields can be omitted before later sequences
are published. A `location_omitted` row preserves a position when its field
will not fit. Always follow `next` through the last page. For a positive
`omitted` count, check complete responses and follow up after the next
Replay. Rows contain locations and categories. `queries.events` selects their Source positions and
`queries.targets` selects available dependency observations. A live query
sees only published records. Recheck after stop. A failed complete timeline
can carry `failure.seq_role` set to `first_finding`. The referenced position
was reached and needs repair. A blocking failure can coexist with earlier
findings and has its own evidence in `failure.queries`.

A blocking primary HTTP assertion can include
`failure.response_context.count` and up to eight `differences`.
Use the kind and JSON Pointer together or check the expected and actual
status. An oversized or non-printable path is left out. These diagnostics
belong to the current blocking position. They carry no commit or binding.

For a fully received primary response, plain JSON comparison can report
multiple `response_body` findings. Each has a JSON Pointer and a change such
as `value`, `type`, `missing`, `unexpected`, `array_length` or `array_order`.
Length and order differences are recorded at the array. Optional-state
differences keep their two states. At most 64 locations are retained for
one plain JSON response. A further difference emits `response_limit`.
A nonzero `limited_responses` makes the observed count a lower bound.
Oversized paths can produce `location_omitted`. These limits are independent
of the overall journal budget.

Only a completed, stateless comparison can take this path. The driver
checks HTTP status and delivery, respects declared rules and rejects
incomplete or invalid evidence. It never derives identity bindings from
these differences. A header finding stays attached to its exchange through
cancellation. The driver records findings at their Source position before
committing that event and increments completed Cases after acknowledgement.
Any retained or omitted difference fails the attempt, including when later
Cases passed. A blocked dependency still needs its own delivery proof.

Current status gives one action and an opaque `action_cursor`. Execute the
action, send its conditional receipt, then read bare `status`. A change of
action or waiting reason advances the cursor. Ordinary sequence progress
leaves it unchanged. When idle use `watch.command`, usually
`status --after CURSOR --wait 30s`. A timeout sets `timed_out: true`.

- `replay_running` and `awaiting_work` allow monitoring alongside worker notifications.
- `awaiting_agent` names the registered specialist. Collect its result or
  wait for `check_agent`. At `delivery_held` the result is recorded and the
  engine will issue `submit_delivery` when ready.
- `unchanged_action` on timeout means a pending operation was already shown.
  Read bare `status` and check for an existing handle before acting again.
- A historical query or warning about a missing Case index has no watch.
  Inspect the selected evidence or repair the missing index before continuing.

When the running executable is replaced in place, the watch resumes with the
new engine and the remaining wait budget.
If `be-replay` and its sibling `traffic-e2e` report different engine revisions,
`status` blocks the next run with `engine_update_required`. The managed worker
verifies the companion before registering the attempt and pins that executable
through Replay startup on Linux.
`run` starts a detached process and returns one JSON receipt when the attempt
is queryable. A gated start returns `accepted: false`. Both point to
`next.command: ["status"]`. Use `run --wait` for the foreground final report.

Bare `status` gives the next coordinator action. `case_review` summarizes
the initial or findings batch, pending Cases, pending sequence references,
ready changes and the failure owner when resolved. Counts refer to scheduled
references. Use `sequences --assignment-id UUID` to expand full membership.
The `handoff.window` bounds in expanded diagnostics span the selected evidence.
Intervening events do not become assignments.

`status --with-assignments` adds worktree reservations, worker runtime states,
scopes and sequence counts to `handoff.assignments`. Integration inputs
appear in `handoff.fixes` and `handoff.rule_plans`. Reported issue evidence
appears in `handoff.engine_gap` when relevant. Use `sequences` for the complete
sequence lists.

The top-level `phase` advances through `preparing_replay`, `building`,
`starting_target`, `replaying`, and `finalizing`, then reaches `complete` after a
pass. Before the first attempt, `phase` and `progress` are `null`.

```json
{
  "phase": "replaying",
  "progress": {
    "last_seq": 17893,
    "end_seq": 942000,
    "previous_last_seq": 4337,
    "cases": {"completed": 3, "total": 150},
    "apis": {"verified": 0, "total": 17}
  }
}
```

`progress.last_seq` is the last reached Source sequence. Source sequences can
have gaps. `last_seq` reaches `end_seq` at completion and is `null` before the
new attempt reaches its first sequence. `previous_last_seq` gives the prior
attempt's endpoint when available. `progress.cases` counts ingress requests,
excluding readiness checks. `progress.apis` counts API labels after applying
`.traffic-e2e/apis.yaml`. Matching a recorded cancellation counts as completing
an exchange. An API label is verified once all its recorded primary exchanges
are complete. An unavailable count appears as `null`.

When a failure occurs within the preceding finalized attempt's reached
sequence range, `failure.previous_attempt` gives that attempt's identity.
Compare its Target commit and engine revision with `session`, or read its
evidence using `status --attempt-id`.
`failure.later_source_seq` can identify an exact match for a timed-out
Target request on another Source connection. Compare the two dependencies
and their connection order before changing the Target.

### Reviewed request matching

An implementer can submit a reviewed Redis PUBLISH, MySQL text query, or HTTP
dependency query with a `confirmed` receipt. The example sequence must be in
the confirmation. The
engine checks the selector and typed field locations against Source and adds
the contract to `request_matching` in `.traffic-e2e/policy-reviewed.yaml`.
The receipt points back to `status`, which asks for the configuration commit
before starting Replay. The receipt can include this member.

```json
{
  "request_matching": {
    "runtime-transcript": {
      "seq": 20311,
      "policy": {
        "kind": "redis_publish",
        "channel": "socketio",
        "when": {
          "/method": "emit",
          "/event": "runtime:rpc",
          "/data/0/method": "runtime.tasks.transcript"
        },
        "fields": {
          "/host_id": {"kind": "identity", "format": {"hex": 32}},
          "/data/0/request_id": {"kind": "identity", "format": {"hex": 32}},
          "/callback/2": {"kind": "identity", "format": "decimal"}
        }
      }
    }
  }
}
```

The example seq is evidence for submission. The saved selector applies across
recordings. Replay loads the committed policy before matching, checks the
decoded structure and exact values, then applies the declared ID and time
contracts to their fields. A time rule declares a format and relation and
uses the dependency request clock. An explicit exact field can be absent in a
recorded PUBLISH variant. Replay preserves its recorded presence and value.
ID and time mappings require their field in every selected variant.
For a recognized Socket.IO RPC PUBLISH, an identity rule for `/callback/2`
uses the publisher's native callback tuple. Separate Socket.IO connections
can reuse the same counter while each callback still reaches its own caller.
Requests that do not match the Source head can wait within the existing
Replay deadline. ID correspondences remain local to the Replay attempt.
The separate timer review handles application waits and scheduling decisions.

For an outgoing HTTP dependency, use `kind: http_query` with an exact
`host`, `port`, `method`, a `path` selector, and `exact_query` listing
the query names to compare literally. For example, a GitLab list policy can
select `GET /api/v4/projects/*/issues` and set `exact_query: [labels]`.
Each recorded occurrence of `labels` must match the corresponding live
value. A request with another label waits for its own recorded exchange.

For a query value generated from the SDK session clock, use
`session_timestamp_ms: {end: 500}` on the same endpoint selector. Each entry
requires 13 decimal digits and bounds the absolute difference in milliseconds.
Choose the limit from observed sampling delays. This compares both readings on
the same Source timeline without applying the wall-clock offset a second time.
Keep stable filters and calendar boundaries in `exact_query`. The two parameter
sets must be disjoint. Never use an identity rule for a sampled clock.

For a SigV4 expiry copied into a Redis message, `kind: redis_sigv4_expiry`
selects the PUBLISH through its `channel` and stable `when` fields. Set
`expiry.path` to the timestamp selector and `expiry.url_member` to the
sibling URL member. Replay checks each timestamp against the signing time
and lifetime in its own URL at whole-second precision. An empty expiry
matches another empty expiry. For this paired contract, the signed URL
comparison preserves its structure and stable values independently of
the delay between signing and Redis publication.

For MySQL `COM_QUERY`, use `kind: mysql_query`, the recorded `database`, and
a `sql` template. Write `?` at literal positions whose values vary across
recordings. Keep fixed predicates in the template to select the intended
query. The placeholders select statements only. Replay compares every
literal against the current recording, including those selected by `?`.

```yaml
request_matching:
  device-workspace:
    kind: mysql_query
    database: task_manager
    sql: SELECT id FROM kinds WHERE kind = 'DeviceWorkspace' AND name = ?
```

| `action.kind` | Coordinator action |
| --- | --- |
| `checkout_target_branch` | Check out a named branch. |
| `select_recording` | Obtain the exact ID of a sealed recording. |
| `switch_recording` | Run `action.command` to select the recording on the current work branch. |
| `confirm_regression` | Obtain caller approval and use `action.command_after_approval`. |
| `configuration_commit_required` | Review the paths in `action.details.files`, commit the intended configuration, and check `status` again. |
| `setup_required` | Route the reported blocker to its owner. Submit the supplied receipt for a repair on the same commit, then read `status`. |
| `engine_update_required` | Follow up on the engine issue and install the revision that addresses it. |
| `restore_candidate` | Restore the registered Target candidate and check `status`. |
| `dispatch_agent` | Launch the named role and report the runtime handle immediately. |
| `notify_agent` | Forward the updated task query to the registered implementer and acknowledge it. |
| `check_agent` | Observe the named handle and report its runtime state. |
| `submit_delivery` | Submit the named agent’s artifact with the supplied command. |
| `advance_required` | Run `action.command` to start a full Replay on the selected revision. |
| `publish_progress_required` | Run `action.command` to recover the passing attempt's progress publication. |
| `progress_commit_required` | Commit the generated file in `action.details.files` and read `status`. |
| `complete` | The checked revision passed Replay and its progress is committed. |

The engine checks that `.traffic-e2e/project.yaml`, `.traffic-e2e/apis.yaml`,
and the effective policy are committed before `run`, `plan`, and candidate
publication. Paths in `action.details.files` are relative to the Target root.

The role, task type and task query identify the single recipient.
`action.next.when: agent_handle_received` requests immediate registration.
`report` acknowledges the receipt and returns the command to read `status`.
The worker’s delivery later uses its task or assignment binding.

```mermaid
stateDiagram-v2
    [*] --> Status
    Status --> Replay: advance_required
    Replay --> Status: run returns attempt_id
    Status --> Dispatch: dispatch_agent
    Dispatch --> Status: report handle
    Status --> Worker: notify_agent or check_agent
    Worker --> Status: report acknowledgement
    Status --> Submit: submit_delivery
    Submit --> Status: plan or report acknowledgement
    Status --> Watch: action is null
    Watch --> Status: cursor changes or runtime event arrives
    Status --> [*]: complete
```

[Delegated task and receipt contract](../plugins/ai-engine/skills/be-replay/references/session-regression.md#dispatch-and-monitor-delegated-tasks)

An eligible committed engine revision can retry once with pending deliveries.
Evidence-backed
gaps from an earlier engine can be carried into the retry for verification.
If Replay stops before those sequences, the next candidate can carry those
gaps forward for verification after the earlier failure is repaired. The action gives its
`target_commit` and the gap count in `pending_engine_gaps`. For other engine
retries, the Target code must match the failed attempt. Configuration-only
commits are eligible. Follow the current `status` action for dispatch and
confirmation. Run the fresh attempt when it returns `advance_required` with
`action.details.reason` set to `engine_changed`.
Status evaluates this retry before the failed attempt's pending strategy
review. An eligible retry provides a fresh trace for review. If the batch's
only pending work is an older engine gap and the retry is blocked, status
shows the retry gate before asking for review.
If the engine fails while preparing a recorded dependency response, status
reports `failure.origin: engine` and keeps the failed sequence for diagnosis.
This failure does not create a Target mismatch batch or require a Case
confirmation before an eligible engine retry. If an engine update is required,
the action is `engine_update_required` with reason `replay_engine_failure`.
Other retry gates appear in `action.details.retry_blocked_by`.

```mermaid
flowchart LR
    select[Select recording] -->|uncatalogued API paths| grouping[Issue Analyst groups APIs]
    grouping --> catalog[Submit groupings and commit catalog]
    catalog --> initial[One complete Case per method and pattern]
    select -->|catalog ready| initial
    initial --> work[Implementer groups]
    work -->|all confirmed| replay[Full Replay]
    replay -->|failed or deferred evidence with known owner| work
    replay -->|unknown owner| analysis[Issue Analyst]
    analysis -->|scope and group for evidenced sequences| work
    replay -->|execution error| setup[Coordinator resolves setup]
    setup -->|repair committed or reported| recheck[Status checks the original handoff]
    recheck -->|advance_required| replay
    recheck -->|outstanding work| work
    work -->|engine update required| engine[Coordinator follows up on engine update]
    engine -->|eligible new revision| replay
    work -->|confirmed sequences and accepted repairs| integration[Integrator]
    integration -->|candidate with all required repairs| replay
    replay -->|full pass with API work complete| preFinal[Integrator checks]
    preFinal -->|checked candidate changed| replay
    preFinal -->|checked candidate already passed| progress[Commit progress]
    replay -->|checked candidate passes| progress
    progress --> complete[Complete]
```

## Diagnostic replay of an incomplete session

For a sealed session with a known loss, keep the original recording and
use a local copy. Leave `capture_complete`, the failure counts, the event
journal and its checksums unchanged. In the copy's `dependency-manifest.json`,
set `coverage.replay_stop_before` to the positive sequence number of the
first unsafe admission. Trace a failed terminal back to its request. A
missing dependency can precede its failure report by minutes. Check for
earlier orphaned admissions and do not use a boundary beyond an unexplained gap.

Run the normal session workflow. Earlier failures still need investigation.
The streaming reader drains the prefix and reports `partial Replay reached
excluded Source sequence` at the specified event. A missing boundary is an
error. Inspect the original tail with `be-replay events`. Report the last
verified sequence, completed Cases, and excluded tail separately. This
diagnostic stop cannot establish a full pass or advance delivery.

## Request evidence at a stop

Foreground `run --wait`, `status` and `task` project the failure from the
same registered attempt. A completed timeline can still fail its verdict.
In that case `failure.seq_role: first_finding` selects the earliest accumulated
repair when there is no blocked event. Its event and Case commands use the
recording that produced the finding. A blocked event keeps priority even
when the attempt also contains earlier repairs.

For dependency request failures, `failure.request_context` captures the
Source operation and a bounded sample of rejected, waiting and arriving
Target requests before cancellation. The sample prioritizes the witness,
the request that triggered rejection and the expected endpoint. Bare status
keeps two rows. The task and expanded status retain up to eight. Counts
describe the snapshot at the first failure. A provider rejecting an undecoded
command can publish a `rejection: command` arrival. Other protocol errors
before admission can appear only in the reason. A transaction mismatch has
`rejection: session_step`. Compare scope, task binding, command and ordering
before interpreting a value mismatch.

Two independent signals can appear on an arrival. `comparison` summarizes
the failed candidate for this Source exchange, with up to eight distinct
provider-approved positions. `byte_changes` samples projected slots on the
same endpoint and operation with compatible or unknown ownership. Replay
inspects at most 128 slots and 128 KiB per sample, reports up to eight
positions, and marks limits. Indices are zero-based. An ID mapping or codec
can explain a byte difference. Neither signal changes matching, creates a
finding, authorizes a later exchange, or counts as an extra failed request.
Follow `failure.queries` for protected payloads and use expanded status or
the assigned task to compare planned and optimistic timer wakes.
[Diagnosis by symptom](../plugins/ai-engine/skills/be-replay/references/api-implementer-diagnosis.md)

### Generated input failures

`failure.generated_context` describes the failed SDK call and the Source
stream at `focus`. The published traffic cursor is still the event awaiting
progress. The coordinator follows the stream's Case request or named task
when known. The recording epoch must resolve the claimed Case request.
A rejected draw leaves the next sample available. A reserved draw needs a
successful SDK write before the Source exit can commit. Dropping a sender
or failing that write fails Replay.

At exit `kind: unconsumed` includes up to eight outstanding streams.
One named process can use the exit event as its work item. Each distinct
Case gets priority over repeated sites in the same Case. The coordinator
reopens each represented Case. During execution, related
sites describe the same owner's recent work only. A correction retry for
`missing_site` or `extra_draw` must supply evidence to the failed owner
and site. Other SDK errors keep their own diagnosis. Observation numbers
belong to the sealed sidecar. Numbers ending in `evidence_seq` belong to the
Source timeline. See [generated inputs](../plugins/ai-engine/skills/be-replay/references/generated-inputs.md#diagnose-the-first-divergence).

`failure.queries.inputs` selects the Cases or task from the failed attempt.
`failure.queries.other_inputs` supplies commands for other owners. Use
`task.guide.inputs` for one assignment. Each command can select multiple
Cases via repeated `--case-request-seq`. Run each array with `be-replay`. The same command appears for
dependency failures with recent draws. To inspect Source before the first
Replay, run `be-replay inputs --recording-run-id ID --case-request-seq SEQ`.
Add `--run-key KEY --attempt ID` for the frozen plan. `frozen_plan` reports
whether a plan existed. Selection by `--source-task-id` includes the named
owner and observed task, and `--site` selects the effective site.
`--observation` selects a recorded sample, `--evidence-seq` a correction.
The default page contains up to 25 rows. Follow `next` to continue or set
`--limit` from 1 to 200. `matched_draws` includes repeated reads.
The query verifies sealed observations without resolving references or
printing any sampled values, selectors, digests or constraints.

## Missing HTTP Case ID

Managed HTTP dependencies carry the Case ID, task ID and operation ID. Source
and Target HTTP clients read the Case ID from the request context established at
ingress. Startup and background tasks supply an explicit process scope and task
ID. Recorder consumes `x-traffic-e2e-request-meta` before forwarding upstream.
Replay uses the recorded Case ID to distinguish otherwise identical requests.

If Recorder reports `Source seq ... HTTP dependency ... missing Case ID metadata`,
it closes admission, drains the recording and marks the batch failed. For a
missing Target header, Replay reports the HTTP method and path with the expected
Source seq in the failure. Check that the route's client uses `RequestHttp` or
the context-aware HTTP SDK send path. At a spawn boundary, check that the task
inherits the request context. A sealed batch missing the metadata must be
recorded again with an instrumented Source.

## Repeated MySQL schema inspection

In event replay a Target pool can issue an extra text `SHOW CREATE TABLE`
when the Source reused connection metadata. Recorded requests take priority.
Only an already delivered, complete table definition can supply a local reply.
The endpoint, database, user, connection settings and SQL must agree. The next
recorded statement must belong to the same transaction and observation owner
and must not itself be a SHOW statement. Before the first write, ordinary
reads can leave no transaction anchor. In that case the Target must already
be in a transaction and the next statement must be admissible without a
predecessor. The reply preserves the current
transaction and consumes no Source event. DDL invalidates the endpoint cache.
This does not cover ordinary SELECTs or missing Target inspections.

## Inspect evidence

The coordinator handles `setup_required`, including unreadable Source
artifacts. A Target image build failure names the code integrator and the
attempt evidence. After a committed build repair, read `status`. A descendant
of the admitted candidate that changes only the Target's `Cargo.lock` can
resume verification after a failed build. A repair to the environment on the
same commit uses the supplied `setup_resolved` receipt. The engine rechecks
the original handoff, including the selected Cases and policy
findings. `session` continues to identify the latest execution attempt.
`failure.seq` identifies the Source position when available. For a
`reported_engine_gap`, `action.details.seq` locates the reported blocker and
`action.details.reported_engine_revision` identifies the CLI that received the
report when available. Use `status --with-assignments` to read its evidence.
Inspect the exact failure, recorded generation sites and related timer
evidence. Use the assigned Case through its last linked event. An ownership
dispute reopens the specific exchange. A subsequent failure reopens only
the affected Case or task and retained differences. Integrate all accepted
repairs before an ordinary retry.

Read the exact Source event and page the surrounding timeline using the
recording ID and sequence from status. Use `--from-seq` before the failure to
see preceding requests.

```sh
be-replay --target-root /absolute/target events --recording-run-id ID --seq SEQ
be-replay --target-root /absolute/target events --recording-run-id ID --sequences-file assigned.txt
be-replay --target-root /absolute/target events --recording-run-id ID --event-type scheduler
be-replay --target-root /absolute/target events --recording-run-id ID --event-type source_timer
be-replay --target-root /absolute/target events --recording-run-id ID --from-seq 182 --window-seconds 60
be-replay --target-root /absolute/target apis --recording-run-id ID --case-pattern '/reports/*' --from-seq FROM --through-seq THROUGH
```

Keep all filters fixed across pages. Pass `next_after_sequence` as
`--after-seq` until the cursor is null. The limit counts matching rows
(default 50, maximum 200). A time window starts at the first timeline event
at or after `--from-seq`, before filtering or pagination.
Lower `--from-seq` when the related request precedes the failure. The default
page hides server push notification lifecycle rows and includes client
commands such as Redis `PUBLISH` and `SUBSCRIBE`. Add `--with-push-event` to
show the push rows in a page. Repeat `--seq` to select exact events, including
push rows. Alternatively supply a nonempty file of positive sequences from
`be-replay sequences`, separated by commas or newlines. Results follow
Source order with duplicates removed. Check for gaps before confirming work.
On a complete immutable local recording, a page can seek past unrelated rows.
A successful query alone does not establish that the skipped prefix is valid.
Partial recordings authenticate the intervening chunks during inspection.
Replay still verifies the full recorded sequence up to its allowed boundary.

Use `--event-type source_timer` for recorded register, wake and cancel events,
including waits that finish after the HTTP response. Use `--event-type scheduler`
to review job registrations, submissions and deliveries. A type filter narrows
explicit selections as well. Summaries omit HTTP bodies, query strings and
headers, and scheduler arguments and results. Use `events --payload` for the
specific protected event when needed. Keep all evidence private.
Use `be-replay dependency <seq>` for the protected request and result
associated with a dependency admission. Use `be-replay target --attempt ID
OBSERVATION_ID` for the authenticated Target observation named by `failure`.
For historical attempts, add both `--run-key KEY` and `--recording-run-id ID`.
The commands in `failure.queries` include their original selectors and
remain scoped after changing the active recording. Explicit `--report`
remains available for reading a specific report file.

When the report says a Target dependency request is missing Replay ownership
metadata at a Source sequence, inspect that dependency with `be-replay
dependency <seq>`. Check that the Target client sends the inbound Case ID
through its request context. A process-owned operation carries a process
scope instead. MySQL matches this scope on application SQL and uses the
native connection proof for driver transaction controls.
The case-pattern query finds the first matching primary request across HTTP
methods within the inclusive sequence bounds. It returns the actual method,
request sequence, and exchange. Reuse the bounds and pass its
`next_after_sequence` as `--after-seq` to locate the next request.

## Plan, implement, and verify

For a delegated `api_grouping_required` task, the analyst returns a case
pattern and group for each uncatalogued API label. The coordinator submits
those rows with `be-replay plan --findings FILE` and the registered task and
handle. The engine writes the catalog and registers API
implementation work. Commit the catalog before implementer dispatch. A path
that matches an existing pattern inherits that group.
The catalog establishes routing. Verify each recorded method and pattern
against its selected Case even when its group was already catalogued.

Follow `dispatch_agent`, `notify_agent` and `check_agent` for the groups with
implementation work. If all slots are in use, register completed deliveries
to open slots for queued groups. The first run waits for each selected
Case to be confirmed or repaired and for integration of all changes.

For a requested owner, submit the analyst's `ownership` with the current
`failure.seq`, `scope`, and `group` under the registered task and handle.
The scope uses `api:/case/pattern` and the catalog group for an API, or
`job:NAME`, `startup`, or `shutdown` with the group responsible for the work.
An API scope groups the same Case pattern across methods. Each selected
Case retains its actual HTTP method and request sequence.
Each active group uses one worker
and a fixed path under `.traffic-e2e/local/rewrite-worktrees/api-implementer-<n>`.
Use `--max-implementers N` to set the concurrency limit from 1 to 16. Slots
are reused across recordings. Only assignments in the selected recording
reserve slots for new dispatch. Switching back restores that recording's
assignment IDs and paths. Use `status --with-assignments` for complete handoffs.
Register the handle returned by the agent runtime with `state: started`.
Query the runtime and report `state: running` for an active implementer or
`state: exited` for an implementer that stopped before delivering. An exited
worker's assignment can be resumed or dispatched again. Refresh an observation
when the engine asks. Check and register workers for the selected recording
after a switch. [Implementer registration](../plugins/ai-engine/skills/be-replay/references/session-regression.md#plan-implement-and-verify)

`be-replay sequences --assignment-id UUID` lists assigned Source sequences
one per line. Use `--scope` to filter an assignment, or `--task-id TASK` to
read outstanding sequences for an ownership analyst. Both accept an
exclusive `--after-seq` and `--limit`. When an implementer can establish a
dependency's owner with an explicit request link or the relevant Source call
path, submit a `sequence_ownership` receipt anchored to the assigned request.
The analyst submits ownership or unresolved findings with `plan --findings`.

Implementers compare each assigned event's input and output formats and
check the applicable Target branch. They implement missing or mismatched
behavior and run tests specific to their changes. Submit the unchanged events
with `kind: confirmed` and `format: matches`. Check the original generation
site for a changing timestamp, ID or derived value. Use one
`sequences_file` per group and assignment for each shared outcome, with
comma-separated or newline-separated Source sequences. Register each worker
before delivery. Initial work uses the same Case receipts.
[Confirmation format](../plugins/ai-engine/skills/be-replay/references/session-regression.md#confirm-assigned-cases)

When evidence requires an explicit policy change, register its additive
fragment and Source evidence with `be-replay rule plan --file FILE`. The
engine requests integration once every required sequence in the batch has a
confirmation or accepted repair. The
integrator merges all required fixes and uses `be-replay rule apply` to apply
all required plans as one policy edit in the integration worktree. Deliver
a clean integration immediately. When the merge conflicts, the integrator resolves the
conflicts and runs only tests directly related to the resolution. Review
checks, standalone builds, and Clippy are prohibited for integrators. The
coordinator publishes the candidate and submits its exact commit, included
fixes and included rule plans with the registered task, handle and task's
`attempt_id`. The candidate receipt's optional `checks` field carries test
results from conflict resolution. Follow `advance_required` to start full Replay.
The engine verifies sequences when Replay reaches them.
[Plan and report formats](../plugins/ai-engine/skills/be-replay/references/session-regression.md#plan-implement-and-verify)

Once Replay passes and API work is complete, the engine dispatches `pre-final`
to a code integrator. The integrator runs `delivery.quality_check` in the
Target and reports success through `be-replay review check`. Review checks
cover Source changes, including the file length limit and Replay isolation.
The engine requests another Replay when the checked candidate changes.
A candidate already verified by Replay proceeds to its progress commit.
Committing `.traffic-e2e/progress.yaml` keeps the verification for that candidate.
[Pre-final validation and Replay](../plugins/ai-engine/skills/be-replay/references/coordinator.md#pre-final-validation-and-replay)

On the persistent driver connection a successful wait or commit returns
an acknowledgement. The driver requests Session progress separately.
Progress includes blocking evidence and the current position. The final
report retains all derived HTTP exchange receipts. Receipts stay out of
per-event acknowledgements and progress reads, even on a failed attempt.

Session Replay advances recorded I/O on the shared timeline as soon as its
matching request, delivery receipt, or timer gate allows it. Fast mode dispatches
primary HTTP requests as soon as their Source seq is ready. Target execution and
actual I/O take real time.
An unplanned Target SDK wait uses the Source session clock. A mismatch can
include nearby optimistic timer wakes for diagnosis. Target-owned timer
corrections can be shared by multiple recordings. [Replay timer mechanics](replay-timers.md)

Session Replay holds early ordinary requests until a Target request matches the
current Source event. On a pipelined FIFO connection this also releases earlier
requests on that wire once each matches its own recorded exchange. Responses
are written in Target wire order and verified at their original Source events.
While waiting for a Source request, Fast Replay can serve an exact read from a
different Source connection that overlapped it in the recording. This includes
an admitted read whose reply has yet to start or an arrived request matching the
next exchange on that connection. The provider establishes read and result
semantics, and the scheduler verifies preceding requests, intervening operations
and actual write receipts.
[Dependency SDK connection requirements](dependency-provider.md#target-sdk-的-replay-连接模式)

Replay keeps identity mappings for the full session so later events can
refer to the same translated values. The sealed mandatory dependency count sets the
identity count budget, and retained values share a fixed memory limit.

When a verified JSON response establishes a correspondence for an opaque
identifier, a later ingress request can reuse the Target value in an exact URL
path segment or query value. For example, a create response can supply the
generated session ID and token for a later poll. Replay retains those
connections in memory, skips ambiguous values, and keeps the original Source
request and each dependency's case ID as matching evidence.
For a signed token inside a verified response URL, a later request can reuse
the Target token under the same query parameter. Replay finds this mapping
using the original Source token even when a request rule re-signed that token.

Each recorded ingress request contributes one case to its HTTP method and
route in `.traffic-e2e/apis.yaml`. For requests absent from the catalog, the
label uses the literal path. A case is verified when its response or recorded
cancellation completes. Readiness probes and dependency traffic contribute
to event verification only.
The catalog labels the report. The replay workload is determined by the
recording, including all selected ingress, startup, and background events.
Each Session attempt starts at Source launch and matches the entire timeline.

`be-replay run --wait` reports matched event counts and recorded and verified counts
per API. After all events pass in a session with API cases, it adds one
regression to `.traffic-e2e/progress.yaml` and retains existing API history. A sealed recording
contributes once across retries. The route labels used by the first successful
publication remain in the history if the catalog changes later. Failed attempts
and sessions without API cases retain their event reports. Check
`session.passed` for the Replay verdict and `progress_published` for publication.
The run result reports any progress-publication error separately.
