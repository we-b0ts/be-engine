# API Implementer Delivery

Commit the Target code repair in the assigned worktree. Run the
assignment-specific tests against the delivered version. For a rule change,
return the [rule proposal](api-implementer-rule-diagnosis.md#submit-a-rule-plan).

Start with `task.guide.confirmed` or `task.guide.fixes`. Replace the file,
commit and test placeholders for the actual outcome. Return the assigned `group`, `assignment_id`, full commit ID, exact
`sequences_file` covered by the change, and focused test results in `checks`.
A short verification conclusion is sufficient for a fix.
Write the Source sequence numbers one per line or comma-separated. Use an
absolute path or a path relative to the receipt JSON.
Use the ID from the full handoff for the original recording. Pass along any
required startup inputs so the coordinator can apply them before Replay.

When an assignment adds a Case or finding covered by a repair awaiting integration,
submit the additional sequences with the same commit and current assignment
ID. Replay adds them to that repair's delivery.

For assigned Case sequences that need no change, return `kind: confirmed`
with the group, assignment ID, sequence file, and `format: matches`. Replay
evaluates value strategies from its own evidence. For initial work, run route and
handler tests and use the same sequence receipts. Include the primary request
with the last delivery for its Case. If outcomes differ, submit member files
first and keep the request in the final file. Only a failed attempt can
supply evidence for `rule plan`. [Confirmation format](session-regression.md#confirm-assigned-cases)

Use a `kind: sequence_ownership` receipt only for an unassigned dependency
whose owner cannot be recovered from the recording or a frozen correction.
For a recording-local adjustment, give the coordinator the recording ID,
affected sequences, evidence and a private path to the proposed change.
Keep ignored `.traffic-e2e/regression.yaml` files local. Never commit raw
tokens or private payloads. Only use a fix receipt for a committed change.
Separate Source instrumentation for future recordings from Target business
fixes so the release can take just the latter.
For work added after a reservation ended, use the new assignment ID for delivery. Use a rule
plan when evidence establishes that Replay needs an explicit policy change.
[Claim format](session-regression.md#claim-unassigned-dependencies)

For concurrent requests whose ordering can be corrected by an existing wait
or dispatch checkpoint, return the recording-local plan and the verified
Source boundaries to the coordinator. The changed plan earns one retry
through `status`. [Target timers](target-timers.md)

Alert the coordinator immediately when the evidence identifies an engine gap.
Do not wait for the formal receipt to notify them. Submit a confirmed engine gap only when actionable Target repairs, plan
adjustments, and verification for the failure are exhausted and the evidence
requires a change to the engine. Include the group, assignment ID, Source
sequence file, observed result, and specific missing engine capability. The
coordinator handles [maintainer notification](engine-notification.md).
[Engine gap report](session-regression.md#plan-implement-and-verify)
