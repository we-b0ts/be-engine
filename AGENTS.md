# Repository Map

## Overview

This is a Rust traffic E2E engine and backend rewrite coordinator. It records
HTTP, HTTPS, HTTP gateway, fake-DNS TCP/UDP gateways, MySQL, and Redis
traffic, then replays and verifies recorded contracts. Standard Source
recording seals one globally ordered event session.

The root `src/` owns three CLI entrypoints and a public API facade.
Workspace crate directories sit at the root with short names, for example
`engine-replay/` for the Cargo package `traffic-engine-replay`.
`traffic-e2e-app` composes the independent `traffic-rewrite` coordinator and
`traffic-replay-runtime` session service over shared `traffic-engine` services.
`traffic-engine` provides repository initialization and the shared service facade.
`engine-e2e-run/` contains `traffic-engine-e2e-run`, which owns managed E2E
execution and Target lifecycle. Shared
environment, configuration, evidence, policy, recording, Replay and verification
adapters live in the corresponding `traffic-engine-*` packages. `traffic-replay`,
`traffic-rewrite-core`, `traffic-recorder` and `traffic-recording-store` retain
implementation-independent kernels and contracts. `traffic-e2e` exposes
recording, replay, configuration, and diagnostics. Standalone Case workflows
retain `prepare`, `run-api`, `run`, `status`, `recover`, and `abort`.
`be-replay` manages Source sessions through `init`, `startup`, `run`,
`switch-recording-id`, `status` and `task`. Inspect evidence with `apis`, `events`,
`dependency`, `target`, `inputs`, `findings` and `sequences`. Coordinate delivery
with `plan`, `rule`, `review`, `publish-progress` and `report`.
`backend-rewrite-admin` owns explicit administrator repair. Recorder
configuration starts from `config/project.example.yaml`. Repository scripts are
development or manual host-trust tools only.

`traffic-e2e record` runs Source and Recorder directly with optional Redis
coordination. Projects own the recording container. `be-replay` verifies
completed recordings. See [docs/recording.md](docs/recording.md).

## Read First

- Development, runtime, recording, replay, and testing commands:
  [docs/development.md](docs/development.md)
- Managed Source session verification and evidence:
  [docs/session-regression.md](docs/session-regression.md)
- Backend Replay workflow and role instructions:
  [be-replay skill](plugins/ai-engine/skills/be-replay/SKILL.md)
- Traffic-e2e-specific package and module ownership:
  [docs/code-organization.md](docs/code-organization.md)
- Traffic recording, replay, and verification skill:
  [plugins/ai-engine/skills/traffic-e2e/SKILL.md](plugins/ai-engine/skills/traffic-e2e/SKILL.md)

## Essential Commands

Before opening or updating an MR, run at least the following. Replace
`origin/main` when the MR targets another branch:

```bash
cargo fmt --all --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
CODE_ORG_BASE=origin/main \
  plugins/ai-engine/skills/be-replay/scripts/check-code-organization
```

Useful focused tests:

```bash
cargo test -p traffic-protocol-mysql
cargo test -p traffic-protocol-mysql-sql
cargo test -p traffic-protocol-mysql capture::semantic
cargo test proxy_integration
```

For local recording and replay:

```bash
traffic-e2e diagnose recorder --config .traffic-e2e/project.yaml
traffic-e2e replay path/to/case-dir
traffic-e2e replay --no-intercept path/to/case-dir
traffic-e2e target exec -- path/to/prebuilt-target
```

## Non-Negotiable Rules

- Keep async code on `tokio`.
- Model engine-owned data with a known schema as typed Rust structs and enums.
  Use Serde directly on those types when reading or writing JSON, especially in
  request matching, replay delivery and evidence collection. Use
  `serde_json::Value` and other untyped containers for genuinely dynamic
  documents. Reuse parsed or projected data across consumers of the same request.
- Do not replace `.cargo/config.toml` registry settings unless explicitly asked.
- Do not commit generated CA files, traffic recordings, test captures, local
  swap files, `target/`, `data/`, `recordings/`, or `.traffic-e2e/local/`.
- Use `dependencies.jsonl` for replay-oriented semantic dependency data.
  Use `dependencies-debug.jsonl` only for protocol-level debugging.
- In ordinary Session Replay, match only the first unclaimed request on each
  recorded connection, including when looking ahead for a better value match.
  In Fast mode, an exact read on another connection may reply early when the
  Source requests overlapped and the provider and recorded span establish
  independence. For a stalled duplicate with no ready candidate, Fast may use
  a later matching exchange with no native session step, while an earlier
  request on its recorded connection is pending.
  For a pipelined FIFO protocol, a match at the Source head also authorizes
  the Target wire's outstanding prefix to reply in wire order. Match every
  predecessor to a distinct eligible exchange. Advance Source events with
  actual write receipts. See the
  [dependency integration contract](docs/dependency-provider.md).
- Preserve MySQL `CLIENT_SSL` behavior end to end: recording terminates TLS on
  both sides for semantic capture, and replay accepts TLS with the replay CA.
  Keep the permissive self-signed certificate policy isolated to the recording
  connector for MySQL upstreams; HTTPS verification must remain strict.
- Keep sensitive data handling explicit. Add newly sensitive headers to
  `recording.redact_headers` defaults or document the choice.
- Before changing product code, follow this repository's
  [module ownership and code-organization requirements](docs/code-organization.md).
  Treat the initial boundary as a hypothesis and review the implemented
  responsibilities again before completion. Keep feature-local structural
  convergence in scope and unrelated legacy cleanup out of scope.
- Product source files must not exceed 1000 lines after a change. If a touched
  file is already over 1000 lines, follow the backend code-organization rules
  and split the relevant responsibility before adding new behavior.

## Git Hygiene

Work on feature branches. Keep commits focused and avoid committing unrelated
local edits. Before pushing, confirm:

```bash
git status --short
git diff --check
```
