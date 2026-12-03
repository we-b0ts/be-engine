# External Recording Evidence

The deployment caller owns the `traffic-e2e record` process and container.
Place the completed run in the initialized Target's
`.traffic-e2e/local/artifacts/recordings/<run-id>/` directory. Preserve the
entire sealed tree, including `dependency-manifest.json`, `events.tsv`, the
network manifest, indexes, and payload segments. Encrypted headers require
the matching private key at `.traffic-e2e/local/secrets/traffic-e2e-enc.sec`.
Keep the key outside the Target process and preserve its private permissions.
For delegated analysis, use the Source repository and revision supplied by
the recording owner with that recording.

Recorder captures concurrent ingress and dependencies on one Source timeline
from launch through exit. The recording caller selects ingress through the
HTTP gateway rules. Recorder opens ingress at readiness. Optional coordination
Redis handles discovery and ingress reservations. On normal shutdown, Recorder
closes admission and gives active ingress up to 15 seconds to finish.
Remaining active requests receive an `engine_shutdown` cancellation before
Recorder stops Source and seals the run.

New recordings default the Source's `PYTHONHASHSEED` to `1`. The recorder
records the selected fixed seed in the sealed dependency manifest and managed
Replay passes it to the Target process. The Source owner can supply a
different numeric seed with `PYTHONHASHSEED` or `--python-hash-seed`.

Keep ingress paths verbatim, including trailing slashes and repeated
separators. A recorded 404 is normal assertion evidence. Selected ingress
HTTP upgrades, CONNECT, and request trailers fail Session capture. Ordinary
response streams and response trailers have recorded events.

Use the exact 14-digit recording ID when starting the approved round with
`be-replay run --user-confirm --recording-run-id ID`. For missing or incomplete
evidence, obtain a sealed external recording. The work branch retains its
recording across Target repairs. Start a new round when Source workload or
capture needs change. See [Source Session regression](session-regression.md).
