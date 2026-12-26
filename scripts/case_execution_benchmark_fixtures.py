"""Explicitly synthetic central-only inputs for the HTTP Case benchmark."""
import base64
from functools import cache
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import uuid


WORKLOADS = ("mysql-strict", "mysql-json", "redis-strict", "redis-json")


def encoded(value):
    return {"encoding": "base64", "data": base64.b64encode(value).decode(), "truncated": False}


def json_bytes(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(json_bytes(value) + b"\n")


@cache
def fixture_tool():
    """Compile once, outside measurement, with Cargo's actual output directory."""
    command = [
        "cargo", "build", "--locked", "--message-format=json-render-diagnostics",
        "-p", "traffic-engine-recording",
        "--example", "bench-case-fixture",
    ]
    output = subprocess.check_output(command, cwd=Path(__file__).resolve().parents[1], text=True)
    for line in output.splitlines():
        message = json.loads(line)
        if message.get("target", {}).get("name") == "bench-case-fixture" and message.get("executable"):
            return message["executable"]
    raise RuntimeError("Cargo did not produce the synthetic recording tool")


def create_fixture(work, workload, cases, queries, replay_port, target_port):
    """Build once, then copy identical sealed input bytes to both binary projects.

    The target program contains operations only. It never contains primary
    response oracles; those are independently recorded in expected-response.json.
    """
    builder = work / "synthetic-build" / f"{workload}-{cases}"
    root = builder / ".traffic-e2e/local/artifacts/recordings" / f"{workload}-{cases}"
    root.mkdir(parents=True)
    host = "sql.case-benchmark.invalid" if workload.startswith("mysql-") else "redis.case-benchmark.invalid"
    identifiers, programs = [], {}
    for ordinal in range(cases):
        case_id = str(uuid.UUID(int=0x10000 + ordinal))
        identifiers.append(case_id)
        case = root / case_id
        case.mkdir()
        write_json(case / "request.json", {
            "method": "GET", "uri": f"/case/{case_id}", "headers": {},
            "body": encoded(b""), "request_started_at": datetime.now(timezone.utc).isoformat(),
        })
        calls, results = [], []
        for number in range(queries):
            identity = ordinal * queries + number
            key = f"case-benchmark:{ordinal}:item:{number}"
            if workload == "mysql-strict":
                calls.append({"sql": f"UPDATE benchmark_entries SET value=1 WHERE case_ordinal={ordinal} AND item={number}"})
                results.append(1)
            elif workload == "mysql-json":
                calls.append({"ordinal": identity})
                results.append(1)
            elif workload == "redis-strict":
                calls.append({"command": "GET", "key": key})
                results.append(f"value-{ordinal}-{number}")
            elif workload == "redis-json":
                calls.append({"command": "SET", "key": key, "ordinal": identity})
                results.append("OK")
            else:
                raise ValueError(f"Unknown workload {workload}")
        write_json(case / "expected-response.json", {
            "status": 200, "headers": {"content-type": ["application/json"]},
            "body": encoded(json_bytes({"case_id": case_id, "completed": queries, "results": results})),
        })
        programs[case_id] = {"calls": calls}
    write_json(root / "synthetic-benchmark.json", {
        "kind": "traffic-e2e-synthetic-benchmark", "cases": identifiers,
        "queries": queries, "host": host, "port": replay_port, "workload": workload,
    })
    # Use the installed Recorder implementation. The measured binaries read
    # copies of the same sealed directory and never depend on test features.
    central = Path(subprocess.check_output([fixture_tool(), "record", root], text=True).strip())
    policy = builder / ".traffic-e2e/policy.yaml"
    policy.write_text(
        "format: traffic-policy/v3\nrules: []\n" +
        ("json:\n  fields:\n    /request_id: {kind: identity, formats: [uuid]}\n"
         "    /created_at: {kind: time, formats: [unix_seconds]}\n" if workload.endswith("-json") else "")
    )
    secret = builder / ".traffic-e2e/local/secrets/traffic-e2e-enc.sec"
    secret.parent.mkdir(parents=True)
    secret.write_bytes(base64.b64encode(os.urandom(32)))
    secret.chmod(0o600)
    specification = work / "synthetic-inputs" / f"{workload}-{cases}" / "target-program.json"
    write_json(specification, {
        "kind": "traffic-e2e-synthetic-http-target/v1", "workload": workload,
        "replay_port": replay_port, "target_port": target_port, "cases": programs,
    })
    copies = {}
    for label in ("baseline", "candidate"):
        project = work / label / f"{workload}-{cases}"
        destination = project / ".traffic-e2e/local/artifacts/recordings" / central.name
        destination.parent.mkdir(parents=True)
        shutil.copytree(central, destination)
        paired_policy = project / ".traffic-e2e/policy.yaml"
        shutil.copyfile(policy, paired_policy)
        paired_secret = project / ".traffic-e2e/local/secrets/traffic-e2e-enc.sec"
        paired_secret.parent.mkdir(parents=True)
        shutil.copyfile(secret, paired_secret)
        paired_secret.chmod(0o600)
        copies[label] = {"project": str(project), "source": str(destination), "policy": str(paired_policy)}
    return {
        "workload": workload, "cases": cases, "queries": queries, "case_ids": identifiers,
        "replay_port": replay_port, "target_port": target_port,
        "program": str(specification), "copies": copies,
        "locations": str(root / "source-locations.jsonl"),
    }


def input_hashes(fixture, checksum):
    inputs = {field: checksum(Path(fixture[field])) for field in ("program", "locations")}
    for label, locations in fixture["copies"].items():
        root = Path(locations["source"])
        files = {str(path.relative_to(root)): checksum(path) for path in root.rglob("*") if path.is_file()}
        files["@policy"] = checksum(Path(locations["policy"]))
        files["@key"] = checksum(Path(locations["project"]) / ".traffic-e2e/local/secrets/traffic-e2e-enc.sec")
        inputs[label] = files
    if inputs["baseline"] != inputs["candidate"]:
        raise RuntimeError("Central Source inputs differ between benchmark binaries")
    return inputs
