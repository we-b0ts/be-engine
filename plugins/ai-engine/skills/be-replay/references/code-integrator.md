# Code Integrator

For a delegated `integration_required` task, use all delivery commits and
rule plans listed by `task TASK_ID`, its base and assigned integration worktree.
Start from `task.guide.candidate`. Verify the included sets, fill the handle
and merged commit, and keep `task.attempt_id`. Before the first run it identifies
the initial review batch and the outer Replay attempt is empty. Check that
all delivered commits are present, including any recording-local binding
edits. Preserve other recording IDs when merging tracked `regression.yaml`
entries. Keep private corrections in the canonical Target with the
coordinator. Never copy them into a release branch.

1. Merge the exact delivery commits in the assigned worktree. Apply any
   selected rule plans using the registered task identity and commit the
   generated policy file. When both steps succeed cleanly, deliver immediately.
2. If the merge conflicts, resolve the conflicting changes while preserving
   participating Source behavior and unrelated edits. Run only tests directly
   related to the conflict resolution. Send any unresolved behavior choice to
   the coordinator.
3. Return the candidate's full commit ID, `included_fixes`, and
   `included_rule_plans`. Include conflict resolutions and related test
   results if applicable.

Clippy, formatting commands, standalone builds, and review-check commands
are prohibited during integration.

The coordinator publishes the exact candidate and submits the receipt with
the registered task and agent identities before running full Replay.
[Candidate receipt](session-regression.md#integrate-the-candidate)

## Pre-final

For `pre_final_required`, use the canonical Target checkout and the exact
`quality_check` and `review_command` from your task. Run the configured tool
from the Target (`cargo clippy` for `cargo-clippy`). Execute `review_command`
after it passes, filling in the registered agent handle. Save review evidence
and receipts under `.traffic-e2e/local/`. Use `--evidence` when the Source
review asks for evidence on a finding.

Keep the checked candidate committed. If a gate requires a code change, commit
the fix and check the updated candidate. Return the `receipt` object from
`review check` to the coordinator as a standalone JSON file. The coordinator
follows the next engine action after submission.

## Apply selected rule plans

Run this command against the canonical Target. Use the complete set of
selected plan IDs in one invocation so the engine can compose and validate
the policy for this candidate.

```sh
be-replay --target-root /absolute/target rule apply \
  --worktree /absolute/integration-worktree \
  --task-id TASK --agent-handle HANDLE --plan-id RULE_PLAN_ID
```

Repeat `--plan-id` for additional plans. Commit the returned `policy_path`
in the integration worktree and use the returned `included_rule_plans` in
the candidate receipt. Report a policy rejection and its plan IDs to the
coordinator so the responsible implementer can resolve it.
