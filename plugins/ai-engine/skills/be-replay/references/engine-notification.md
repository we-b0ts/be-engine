# Engine escalation and verification

## Before recording or Replay

The coordinator (or the person running capture alone) checks the user's
instructions, project runbook and existing handoff for an agreed way to reach
the engine maintainer. Reuse an established route across batches. Workers
return evidence to the coordinator so only one person sends each report.

If no route is known, ask before starting either phase, for example:

> 录制或回放遇到引擎问题时，应该通知谁、通过什么渠道？可以指定维护者和工单项目、群或联系人，也可以由我在当前会话提供报告，交给你转达。

Record the destination, permitted disclosure and reply path in the private
working notes. A destination alone does not authorize sending. If no route
is available, send permission is absent or delivery fails, give the user a
ready-to-forward report here and mark external delivery pending. Continue
authorized work that does not depend on the fix. Do not assume access to
engine source or require credentials in project files.

## Report a capability gap

Use observable behavior. Target owns application fixes and evidence. The
engine maintainer owns engine diagnosis, code changes and the release.
A missing hook, dropped context or wrong deployed image belongs to the
application or deployment owner. Show why those explanations fail or state
what is still uncertain. A minimal reproduction helps when feasible.

- **Recording:** preserve the first failure before shutdown, image digest
  or revision, run ID, UTC time, readiness, affected protocol and trigger.
  Include the last good operation and observed terminal or missing ACK.
  A missing seq is valid here. Notify directly through the agreed route.
  Do not invent a Replay assignment or wait for a sealed recording.
- **Replay:** include recording and attempt IDs, engine and Target revisions,
  failing seq, Case or task, expected event, actual arrivals and relevant
  query commands. When assigned, return the [engine gap receipt](session-regression.md#plan-implement-and-verify).
  The coordinator submits it and separately notifies the maintainer. A
  receipt or an `engine_update_required` action does not send a message.

Give the expected behavior, observed behavior, reproduction steps, impact
and a concrete acceptance check. Redact secrets, private payloads, hostnames
and user data. Keep original evidence local. Record the ticket or delivery
reference and append new evidence to the same issue. Distinguish submitted,
acknowledged, fix available and verified.

## Finish independent work, then wait

Notify as soon as evidence identifies the engine gap. Do not delay notification
until other work or formal receipt submission finishes. Target must not patch
the engine, change business behavior to accommodate it or retry unchanged inputs.

1. Mark the affected operation blocked. Preserve its evidence and outstanding
   assignment. Continue independent API and job reviews, deferred findings,
   Source instrumentation, Target fixes, tests and permitted integration.
2. When only engine-dependent work remains, report the blocker, notification
   status, finished work, pending sequences and resume condition to the user.
   Stop there and wait for the engine upgrade. Do not poll unchanged status,
   force a new attempt, close the affected assignment or claim completion.
3. Resume when the maintainer provides an updated build. Recheck the original
   trigger before marking the gap resolved.

## After the maintainer supplies a fix

Check the deployed revision. For capture, recreate the affected container,
repeat the failing trigger and confirm complete evidence and normal sealing.
For Replay, reuse intact evidence, read `be-replay status` with the updated
engine and follow the offered action. Verify the original sequence and
remaining owner events. Report the result back through the agreed route.
Leave unresolved work open. Never weaken matching to bypass the blocker.
