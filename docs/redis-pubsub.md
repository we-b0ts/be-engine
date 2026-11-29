# Redis Pub/Sub recording and replay

Recorder saves confirmed RESP2 `message`, `pmessage`, and `smessage` frames as
`redis_pub_sub_push` events in semantic dependency JSONL. Binary channel/payload
bytes remain intact. Each event identifies its Redis endpoint/session, source
connection, subscription command sequence, and elapsed time. Subscriptions keep
the existing single-subject confirmation contract. RESP3 push mode and
multi-subject subscribe commands remain unsupported.

Uncorrelated notifications retain unknown ownership until an independent Source
proof and effective task rule establish their owner. Arrival during an HTTP
Case does not make that Case the owner. Replay schedules each
finite notification after its original subscription is matched and confirmed.
Unsubscribe and disconnect prevent later delivery to that subscriber. Different
channels, patterns, shard channels, and source connections remain isolated.

For a selected native Socket.IO namespace, ordinary external adapter broadcasts
use proven request-clock projections instead of subscription age. A completed
standard run must identify one unique original passive namespace subscription
(a validated CONNECT-only input program and clean lifecycle bounds). Windows
from skipped and unselected Cases also participate in the ambiguity check.
An original notification timestamp supplies its request-relative offset; actual
Target request admission and observation of its live namespace CONNECT gate
delivery. The original Global slot, subscription realm, channel, room and all
payload bytes remain intact. Expected response frames and bodies are never
request-driver inputs; preparation reads only original lifecycle/time metadata.
Protected original INPUT uses the same authenticated, in-memory request reader
as execution. Missing keys or tampered envelopes fail preparation; ciphertext
cannot silently erase a namespace, and no plaintext evidence file is written.

Missing clocks or run scope, overlapping or active input programs, and socket
exclusions without an independent live identity proof keep those external slots
unconsumed. Subscription-age timers cannot inject earlier or later broadcasts
into a selected native namespace. Other Redis notification types keep their
existing timers; RPC ingress and self-echoes retain their separate proofs.
Queued native input is fenced by both Case and actual request epoch before and
after TCP delivery, so a stale queue cannot enter another request. Admitted
inputs participate in the started-I/O cleanup barrier until the actual write
finishes; an abandoned or failed write marks its Case unsafe. Closing a Case
prevents new ordinary input admission. The compact notification index stores
namespace-only metadata for this classification.

Replay resolves the original successful subscription by source connection and
command sequence, then checks endpoint, database, username, subscription kind,
subject, and confirmation. Missing or inconsistent subscription anchors fail
loading instead of routing a message to an arbitrary connection.

An ordinary pooled command before the first subscription does not reserve the
later subscriber's physical Target socket. Target may use its normal pool for
that prefix and a dedicated Pub/Sub connection for SUBSCRIBE. Every recorded
predecessor must still complete, and the subscription suffix retains exclusive
connection ownership. Explicit session setup, transactions, unknown session
effects and subscription tails without a proven start retain strict binding.

Recorder retains successful complete RESP2 subscription confirmations throughout
the process lifetime, including idle-time reconnects after HTTP readiness. A
bootstrap subscription remains ordinary Global evidence. An idle runtime
subscription uses `global_dependency_reason: pubsub_subscription`. A subscription
captured with HTTP case ownership keeps that original Case exchange and adds an
identical Global copy marked `pubsub_subscription_mirror`; this is evidence of
the same command, not another command to consume.

For loaded Global notifications, Replay resolves missing anchors from the
completed recording's immutable Case indexes without loading unrelated Case
commands or RPC publishers. A selected Case subscription and its Global mirror
share one consumption slot. A Global-referenced subscription can therefore be
matched during target startup without waiting for that Case to become active,
while its original Case attribution and command order remain intact. Consuming
the subscription once does not permit a second SUBSCRIBE from the mirror.
An explicit Global mirror also supplies the exact subscription for a selected
RPC callback when that connection has no unrelated Global notifications.
The mirror is complete evidence even if its original Case was not published.
Legacy cross-Case recovery without a mirror rejects unfulfilled business or
subscription predecessors instead of skipping their connection order.
Failed, truncated, unsupported, ambiguous, or absent confirmations remain errors.
Rebuilding an index cannot reconstruct missing historical subscription evidence;
those recordings need fresh capture after upgrading the Recorder.

Pub/Sub payloads may contain application secrets or user data, like ordinary
Redis values. They are retained exactly in the private recording artifacts; the
engine does not infer redaction or put message payloads in diagnostic reports.

Ordinary Case-owned JSON notification payloads use the same global
`json.fields` declarations as other value carriers. Declare each actual
logical field position, for example `/payload/clientUserMessageId` for an
incoming envelope and `/data/0/payload/clientUserMessageId` for an outgoing
adapter request. A known complete identity delivers its accepted Target value;
an unknown selected input remains anchored to its Source value. Unselected
fields, channel/subscription framing and finite delivery remain strict.
Socket.IO protocol identity translation and self-echoes retain their native
adapter. Global notifications never borrow the active Case's identity state.

## Source-proven notification ownership

Ordinary notifications use the same active Case admission as other dependencies.
Configured process-task selectors take priority. Notifications between Cases,
unassociated shutdown traffic and explicit implementation-worker ownership
returns require attribution analysis; being Pub/Sub does not itself require it.
Correlated RPC replies retain their original publisher's Case and cannot borrow
a later active Case. Replay accepts Case-owned ordinary notifications as finite
inputs and checks their original subscription, active Case and actual wire delivery.

For sealed recordings produced before ordinary notification admission, the engine
projects unowned runtime pushes with an observed Case into that Case's recorded
primary request/response window. Existing process selectors, correlated RPC replies,
ambiguous observations and inputs outside the window retain their existing scope.
This projection is authenticated and bound into the Replay ownership snapshot;
it does not rewrite Source files, invent a Source proof or certify consumption.
Existing complete recordings need a fresh Replay, not recapture.

A real Source subscriber receive task can own its received inputs without
claiming to identify the external publisher. Declare its complete input scope
with its real Redis subscription command and exact arguments:

```yaml
process_dependencies:
  tasks:
    redis_notification_reader:
      requests:
        - redis:
            resource:
              protocol: redis
              endpoint: cache.example:6379
              database: 0
            operation: SUBSCRIBE
            arguments: [socketio]
```

The actual Source task name, entrypoint and exclusive selector ownership need
independent Source proof. Resource host/port, logical database, username and
channel are exact; omitted username selects anonymous authentication. `SUBSCRIBE`
and `SSUBSCRIBE` currently require one exact argument. Pattern subscription
commands remain unsupported in this compact declaration because their proven
delivery scope cannot be inferred as a concrete channel. Legacy declarations
remain readable without discarding their narrower channel constraints. The rule does not select
outgoing `PUBLISH`, `SUBSCRIBE`, ordinary Redis commands or correlated RPC replies.
The declared command anchors the receive stream; its original Startup or Case
ownership remains unchanged. It does not move the handshake into the task.
Source validation authenticates complete native frames and the original
successful subscription confirmation, including its connection/sequence,
realm, kind and subject. Partial task-selector groups and overlapping owners
cannot acquire attribution.
Task selectors do not carry Source versions. Independently reviewed proof still
binds the concrete immutable Source inventory and is revalidated before use.

Completed old central recordings can apply this rule and independent attribution
overlay without re-recording. The original physical records remain immutable.
Future Recorder versions classify matching received inputs directly under the
configured task. Ownership does not create delivery receipts, reusable messages,
room filters or publisher identity; normal Replay subscription, clock, finite
consumption and final batch checks still apply.

A separately proven process shutdown task may declare ordinary Redis `SET`
under `redis` with explicit ports and exact keys. That classification remains
single-use and does not waive the actual write value, options or delivery.
Patterns, prefixes and initial-load snapshots are not supported for this write.

## RPC adapter

The first correlation adapter supports non-binary JSON Socket.IO Redis-adapter
RPC envelopes. It is independent of application routes, event names, channel
names, and command/result schemas. The reusable Redis protocol owns RESP
framing; the adapter owns `method: emit` plus callback identity and
`method: callback` matching. It does not run Socket.IO/Engine.IO connections,
WebSocket transport, application handlers, or device commands.

At PUBLISH admission, Recorder retains attribution metadata and the adapter's
publisher host, SID, namespace, and callback ID. The completed Redis command
releases its dependency reservation without waiting for an application callback.
A matching callback on another subscribed connection keeps the original Case
only while that Case still accepts dependencies. A later callback is Global
evidence with the original publisher Case ID and exact connection/sequence
reference; it cannot reopen that Case or attach to unrelated HTTP work. Idle RPC
publishers are also retained as explicit Global protocol evidence. This does not
collect arbitrary idle PUBLISH traffic. Channel and endpoint must match; Redis
Pub/Sub itself is independent of logical database. Other publishers' callbacks
remain ordinary notifications. Only successfully forwarded pushes become replay
evidence.

New RPC PUBLISH records carry `rpc_callback_capture: bounded_window`. A sealed
observation window may contain no callback: Replay consumes the finite PUBLISH
and its recorded Redis response, without synthesizing an RPC reply or declaring
the application's task complete. Historical records without that marker still
require exactly one captured callback. Missing historical evidence, duplicate or
orphan references, unsafe/truncated payloads, inconsistent identities, and a
publisher from another Case fail loading. Expected HTTP responses never supply
missing ACKs.

When several recorded subscription generations match the same Target command,
Replay prefers exact subscription anchors required by linked RPC callbacks
within the same Case or Global ownership scope. This preference uses captured
protocol evidence and preserves session identity, exclusive connection claims,
lane predecessors, and single consumption. An unrelated earlier or later
subscription stays unused; Replay does not merge generations or redirect a
callback to a different confirmed anchor.

The target must issue its genuine PUBLISH and subscribe calls. Matching retains
the endpoint/session, channel, event, namespace, complete command data and
every non-identity field. Protocol-generated UUID-v4 hex publisher IDs, namespace
session IDs and positive callback counters use bijective bindings. A session
translation applies only to the validated room/callback SID pair in that RPC
envelope; it does not authorize arbitrary room or application-field changes.
The recorded callback result stays unchanged.

Managed Source sessions bind a callback to the admitted PUBLISH on the same
Redis endpoint and channel using the full publisher, SID, namespace and
counter tuple. Replay delivers the recorded arguments at the original sequence
and subscription generation with the Target's live publisher, SID and counter.
Other notifications retain their existing delivery behavior.

Ordinary callback-null adapter broadcasts share the same process host identity
with RPC calls. Their room, namespace, event and business data remain strict;
only a valid UUID-v4 manager host identity is translated.

For an inbound remote call, a selected Socket.IO Case's original callback
PUBLISH can prove exactly one Global request notification with the same complete
host/SID/namespace/counter, endpoint and channel. Both request and reply need
Source clocks: the notification must fall between the Case request start and
its callback. Ambiguous, missing or contradictory evidence fails preparation.
The notification retains its original Global slot and exact subscription anchor.
Replay delivers it at the Case request clock plus its original Source offset,
after that Case independently observes the live Target SID through an accepted
identity contract. An unbound historical SID cannot create a Target session.
Only the validated room/callback SID pair changes; external host/counter,
business data and other notifications' timers remain intact. The ordinary
subscription timer cannot deliver that slot again, and only actual TCP delivery
consumes it. A queued request cannot escape into another Case. Target must
produce the real callback PUBLISH with that external identity, observed SID and
complete result; premature, altered or extra replies remain unmatched.

A recorded `message` containing the exact bytes of a finite Source adapter PUBLISH
is its Redis self-echo. After strict Target PUBLISH admission and delivery of its
Redis response, Replay delivers that admitted Target payload through the exact
confirmed subscription and the original finite notification slot. This preserves
fresh protocol identities and explicitly authorized generated data without waiting
for the recording's pre-request subscription idle time. The slot becomes consumed
only after actual TCP delivery. Its ordinary notification timer cannot duplicate
that delivery. Unmatched application data, missing Source echoes, different
endpoint/channel identities, and duplicate ambiguous echoes
do not authorize new notifications. Repeated identical broadcasts can use distinct
finite notification slots only when complete Source PUBLISH clocks establish
disjoint intervals in wire order. Each interval starts at that original PUBLISH
and ends before the next identical Source PUBLISH; it must contain at most one
matching notification. Missing clocks, overlapping calls, contradictory wire
order or multiple candidates in one interval remain unsafe. Publication intervals
are prepared once before Target admission; they neither delay Target calls by
Source wall time nor change notification counts. Global notification indexes
retain these Source clocks without storing response payloads. Each subscription retains its recorded
database and authenticated identity; Redis PUBLISH fan-out remains independent
of the publisher’s logical database. Other Global messages keep their recorded
timing and bytes. Notification indexes retain protocol identities, digests and locations; the
sparse digest lookups needed by the loaded adapter publishers are prepared from
metadata before Replay publishes readiness. APIs without those publishers skip
this preparation. Each subscription's lookup is shared across the session's
Cases, while payloads are loaded only for selected echoes. Preparation runs on
a blocking worker before Target connections are admitted, so the first PUBLISH
and subsequent commands on its connection do not pay the full inventory scan.
The lookup remains an in-memory session cache; a fresh Replay prepares its own
lookup without reusing notification consumption state. Preparation failures stop
startup, and preparation counts and elapsed time are logged without payloads.

 A Case-owned callback keeps its
publisher pending until it reaches the confirmed subscriber. A late Global
callback has its own finite delivery obligation; its PUBLISH completes when the
recorded Redis response is delivered and is never consumed twice. Subscriber routing is checked at
callback delivery, so a subscription established while an RPC is pending is
valid when it is ready before the recorded ACK deadline. Missing/ambiguous subscribers, queue
failures and disconnects leave required evidence dirty. Case-owned callbacks
cannot escape their active Case. An exact late Global callback may arrive after
its publisher Case has ended; it never completes or dirties a later Case.

Explicit Source-backed request contracts may select generated RPC application
fields, including per-element times and bounded signed-URL query values. They
compose with the protocol identity adapter using comparison copies; original
request evidence, callback bindings and result delivery remain with their
existing owners. See [Generated Redis request values](redis-generated-requests.md).

The adapter accepts JSON RPC envelopes up to 64 MiB. Capture retains at most
4096 correlation records and expires abandoned metadata after 610 seconds;
those records hold no in-flight reservation.
Global notifications use a paged disk index and one ordered scheduler per
confirmed subscription; their recorded message count has no fixed ceiling.
Replay accepts at most 4096 active subscriptions, with a 256-message delivery
queue per connection and a bounded socket write deadline.
Legacy calls without captured ACKs require fresh recording. The new bounded
window marker permits observed absence while retaining the actual Redis response;
absence alone is never a synthesized timeout-response fixture.

## Validation

`cargo test pubsub` and `cargo test protocols::redis` exercise actual TCP Recorder
and Replay connections,
binary notifications, pattern/shard subscriptions, cross-connection RPC results,
identity translation, strict command data, finite consumption, missing-evidence
rejection, cancellation, and request admission ownership. Both eager and lazy
dependency loading use the same evidence contract and disposable index format.
