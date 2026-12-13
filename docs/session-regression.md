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
primary responses from matching. The 15-second Source SIGTERM grace period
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

Use `task_paths` when Source captured the task ID before named tasks were
available. For an already attributed Case task, include `case_request_seq`.
Use `task_ownership` when a declared process task's dependencies all belong to
one Case. Use `dependency_ownership` when only the listed admission sequences
belong to the Case, such as a thread that recorded using a shared fallback ID.
Each correction uses one selector and preserves the recorded task ID.
Replay freezes the resolved ownership in
`reports/replay-dependency-ownership.json` and applies it before indexing the
requests. The Source recording stays read-only.

A failed attempt creates a compact Case assignment index. The coordinator
uses the failed request or task and the retained deferred findings. The first
failure also selects the first unconfirmed Case per API from the frontier
through the end of the recording. Later failures open a one-minute window in
Source time after the previous window expires, starting at that failure.
Each new window selects the first unconfirmed Case per API. Known ownership
routes work directly to its implementer. A worker expands the assigned Case's
Source sequences with `be-replay sequences --assignment-id UUID`, and
submits confirmations, fix commits, rule proposals, and recording-local
ownership or task binding changes as appropriate.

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
`advance_required` admits the first Replay while confirmed workers continue
implementing. On a named work branch, `switch-recording-id` changes the active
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

Current status gives one action and an opaque `action_cursor`. Execute the
action, send its conditional receipt, then read bare `status`. When idle,
`status --after CURSOR --wait 30s` waits for a new action. Ordinary sequence
progress leaves the cursor unchanged. A timeout sets `timed_out: true`.
When the running executable is replaced in place, the watch resumes with the
new engine and the remaining wait budget.
If `be-replay` and its sibling `traffic-e2e` report different engine revisions,
`status` blocks the next run with `engine_update_required`. The managed worker
verifies the companion before registering the attempt and pins that executable
through Replay startup on Linux.
`run` starts a detached process and returns one JSON receipt when the attempt
is queryable. A gated start returns `accepted: false`. Both point to
`next.command: ["status"]`. Use `run --wait` for the foreground final report.

In `status --with-assignments`, the diagnostics include the analysis window.
`handoff.window` shows its
Source sequence bounds and confirmation counts. The window persists through
Target build and Replay. `required_confirmations` is the total number of
required confirmations in the window. `pending_confirmations` is the number
that remains.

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

A round grants one retry for each eligible committed engine revision. Finish
the window and representative API Cases before retrying. Evidence-backed
gaps from an earlier engine can be carried into the retry for verification.
If Replay stops before those sequences, the next candidate can carry those
gaps forward for verification after the earlier failure is repaired. The action gives its
`target_commit` and the gap count in `pending_engine_gaps`. For other engine
retries, the Target code must match the failed attempt. Configuration-only
commits are eligible. Follow the current `status` action for dispatch and
confirmation. Run the fresh attempt when it returns `advance_required` with
`action.details.reason` set to `engine_changed`.
Status evaluates this retry before the failed attempt's pending strategy
review. An eligible retry provides a fresh trace for review. If the window's
only pending work is an older engine gap and the retry is blocked, status
shows the retry gate before asking for review.
If the engine fails while preparing a recorded dependency response, status
reports `failure.origin: engine` and keeps the failed sequence for diagnosis.
This failure does not create a Target mismatch window or require a window
confirmation before an eligible engine retry. If an engine update is required,
the action is `engine_update_required` with reason `replay_engine_failure`.
Other retry gates appear in `action.details.retry_blocked_by`.

```mermaid
flowchart LR
    select[Select recording] -->|uncatalogued API paths| grouping[Issue Analyst groups APIs]
    grouping --> catalog[Submit groupings and commit catalog]
    catalog --> work[Implementer groups]
    select -->|no required dispatch| replay[Full Replay]
    work -->|first run with confirmed workers| replay
    replay -->|Target mismatch past prior window| window[Find non-push exchanges in the next 30 seconds of Source time]
    replay -->|Target mismatch at or below prior window end| work
    window -->|known owners| work
    window -->|failed event or unassigned matching sequences| analysis[Issue Analyst]
    analysis -->|scope and group for evidenced sequences| work
    replay -->|execution error| setup[Coordinator resolves setup]
    setup -->|repair committed or reported| recheck[Status checks the original handoff]
    recheck -->|advance_required| replay
    recheck -->|outstanding work| work
    work -->|engine update required| engine[Coordinator follows up on engine update]
    engine -->|eligible new revision| replay
    work -->|confirmed sequences and accepted window repairs| integration[Integrator]
    integration -->|candidate with all required window repairs| replay
    replay -->|full pass with API work complete| preFinal[Integrator checks]
    preFinal -->|checked candidate changed| replay
    preFinal -->|checked candidate already passed| progress[Commit progress]
    replay -->|checked candidate passes| progress
    progress --> complete[Complete]
```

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
the original handoff, including the window, representative Cases and policy
findings. `session` continues to identify the latest execution attempt.
`failure.seq` identifies the Source position when available. For a
`reported_engine_gap`, `action.details.seq` locates the window blocker and
`action.details.reported_engine_revision` identifies the CLI that received the
report when available. Use `status --with-assignments` to read its evidence.
An event failure stops delivery at the first divergence. Review pending
ID and timestamp strategies and timer evidence associated with the failed
sequence. An accepted occurrence-specific timer repair can be reverified
immediately. For Target and policy work, the engine opens a fixed 30-second
window of Source time starting at the failed sequence. Each non-push
sequence linked to a matching Source exchange requires confirmation. Explicit
request links and lifecycle evidence establish ownership when available. The
engine assigns the failed event directly when it knows its owner and requests
`ownership_required` otherwise. It requests `lookahead_ownership_required`
for unassigned window sequences. Unresolved owners and open engine gaps keep
the window open.

On a retry, the previous window remains active when the failed sequence is at
or below its inclusive `through_seq`, even if the failure precedes its start.
Existing ownership and confirmations still apply. The current failed sequence
requires a fresh conclusion. A failure past the inclusive endpoint opens a
new 30-second window.

Select one complete Case per recorded HTTP method and catalog path pattern.
A Case wholly in the active window supplies that sample. For an API without
one, use its first recorded Case, including events outside the window. The
Case includes its primary request, recorded response or cancellation and the
dependency events linked to its request. Cases still open at Source Stop
include the events recorded through that boundary. The fixed window and
Cases share confirmations. Case work can extend beyond the window. The
engine carries completed Case sequences into later windows and reopens a
sequence if Replay fails there. Finish both sets of work and integrate the
accepted repairs before the next Replay.

Read the exact Source event and page the surrounding timeline using the
recording ID and sequence from status. Use `--from-seq` before the failure to
see preceding requests.

```sh
be-replay --target-root /absolute/target events --recording-run-id ID --seq SEQ
be-replay --target-root /absolute/target events --recording-run-id ID --from-seq 182 --window-seconds 60
be-replay --target-root /absolute/target apis --recording-run-id ID --case-pattern '/reports/*' --from-seq FROM --through-seq THROUGH
```

Use `--after-seq` with the same `--from-seq` and window to continue a page series.
Lower `--from-seq` when the related request precedes the failure. The default
page hides server push notification lifecycle rows and includes client
commands such as Redis `PUBLISH` and `SUBSCRIBE`. Add `--with-push-event` to
show the push rows in a page. Repeat `--seq` to select exact events, including
push rows. Replay still verifies the full recorded sequence. Use
`events --payload` when analysis needs the protected primary HTTP payload.
Use `be-replay dependency <seq>` for the protected request and result
associated with a dependency admission. Use `be-replay target --attempt ID
OBSERVATION_ID` for the authenticated Target observation named by `failure`.
Explicit `--report` remains available for reading a specific report file.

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
The engine treats previously catalogued APIs as having an implementation and
tracks new HTTP methods independently as they appear in subsequent recordings.
Outstanding implementation work follows the API across recordings of the
branch and closes on accepted integration or a review of existing Target code.

Follow `dispatch_agent`, `notify_agent` and `check_agent` for the groups with
implementation work. If all slots are in use, register completed deliveries
to open slots for queued groups. The first Replay can start when every
selected API task has been delivered or is assigned to a worker confirmed
running.

For a requested owner, submit the analyst's `ownership` with the current
`failure.seq`, `scope`, and `group` under the registered task and handle.
The scope uses `api:/case/pattern` and the catalog group for an API, or
`job:NAME`, `startup`, or `shutdown` with the group responsible for the work.
The engine also assigns known owners' lookahead work to these groups. An API
lookahead scope covers its case pattern across methods.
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
path, submit a `sequence_ownership` receipt anchored to the primary request inside the
window. The analyst submits ownership or unresolved findings with `plan --findings`.

Implementers compare each assigned event's input and output formats and
check the applicable Target branch. They implement missing or mismatched
behavior and run tests specific to their changes. Submit the unchanged events
with `kind: confirmed` and `format: matches`. Replay evaluates automatic value
strategies from its own evidence. Use one
`sequences_file` per group and assignment for each shared outcome, with
comma-separated or newline-separated Source sequences. Use
`kind: review` with `confirms_apis: true` for first-run API work verified by
route and handler tests. Register each worker before submitting its delivery.
[Confirmation format](../plugins/ai-engine/skills/be-replay/references/session-regression.md#confirm-window-sequences)

When evidence requires an explicit policy change, register its additive
fragment and Source evidence with `be-replay rule plan --file FILE`. The
engine requests integration once every required sequence in the window has a
confirmation or accepted repair. The
integrator merges all required fixes and uses `be-replay rule apply` to apply
all required plans as one policy edit in the integration worktree. Deliver
a clean integration immediately. When the merge conflicts, the integrator resolves the
conflicts and runs only tests directly related to the resolution. Review
checks, standalone builds, and Clippy are prohibited for integrators. The
coordinator publishes the candidate and submits its exact commit, included
fixes and included rule plans with the registered task, handle, and current
finished attempt. The candidate receipt's optional `checks` field carries test results from
conflict resolution. The candidate must include all required window fixes
and applied plans. Follow `advance_required` to start a full Replay. The
engine verifies the sequences when Replay reaches them. A full pass closes
the window work. The initial API implementation tasks remain open until the
engine accepts integration or a review that confirms the existing implementation.
[Plan and report formats](../plugins/ai-engine/skills/be-replay/references/session-regression.md#plan-implement-and-verify)

Once Replay passes and API work is complete, the engine dispatches `pre-final`
to a code integrator. The integrator runs `delivery.quality_check` in the
Target and reports success through `be-replay review check`. Review checks
cover Source changes, including the file length limit and Replay isolation.
The engine requests another Replay when the checked candidate changes.
A candidate already verified by Replay proceeds to its progress commit.
Committing `.traffic-e2e/progress.yaml` keeps the verification for that candidate.
[Pre-final validation and Replay](../plugins/ai-engine/skills/be-replay/references/coordinator.md#pre-final-validation-and-replay)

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
