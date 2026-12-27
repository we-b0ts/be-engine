"""Reconcile the serial synthetic Case program with authenticated Target evidence."""

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import uuid

from case_execution_benchmark_fixtures import fixture_tool, json_bytes


def captured_text(field):
    if field["truncated"] or field["encoding"] != "base64":
        raise RuntimeError("Incomplete benchmark value capture")
    data = base64.b64decode(field["data"], validate=True)
    if len(data) != field["original_len"] or len(data) != field["stored_len"]:
        raise RuntimeError("Benchmark value capture length mismatch")
    return data.decode()


def verify_generated(data, ordinal, clock_window):
    payload = json.loads(data)
    expected_id = str(uuid.UUID(int=0x200000 + ordinal, version=4))
    if (set(payload) != {"ordinal", "request_id", "created_at"}
            or type(payload["ordinal"]) is not int or payload["ordinal"] != ordinal
            or payload["request_id"] != expected_id
            or type(payload["created_at"]) is not int
            or not int(clock_window[0]) - 1 <= payload["created_at"] <= int(clock_window[1]) + 1):
        raise RuntimeError(f"Invalid generated UUID, time or protected value in request {ordinal}")


def values(entries, prefix):
    if [entry["location"] for entry in entries] != [f"/{prefix}/{i}" for i in range(len(entries))]:
        raise RuntimeError("Synthetic Target values are incomplete or out of order")
    return [captured_text(entry["capture"]) for entry in entries]


def verify_request(source, target, workload, ordinal, clock_window):
    if source["command"] != target["command"] or source["database"] != target["database"]:
        raise RuntimeError(f"Wrong Target operation at ordinal {ordinal}")
    if workload.startswith("redis-"):
        args = values(target["arguments"], "args")
        expected = [captured_text(arg) for arg in source["args"]]
        if workload == "redis-json":
            verify_generated(args.pop(), ordinal, clock_window)
            expected.pop()
        if args != expected:
            raise RuntimeError(f"Wrong Redis arguments at ordinal {ordinal}")
        return

    literals = values(target["values"], "literals")
    shape = [{"word": word} for word in ("update", "benchmark_entries", "set")]
    if workload == "mysql-json":
        verify_generated(literals[0], ordinal, clock_window)
        shape.extend([
            {"word": "payload"}, {"symbol": "="}, {"text_literal": "/literals/0"},
            {"word": "where"}, {"word": "item"}, {"symbol": "="}, {"numeric_literal": "/literals/1"},
        ])
        valid = literals[1:] == [str(ordinal)]
    else:
        shape.extend([
            {"word": "value"}, {"symbol": "="}, {"numeric_literal": "/literals/0"},
            {"word": "where"}, {"word": "case_ordinal"}, {"symbol": "="}, {"numeric_literal": "/literals/1"},
            {"word": "and"}, {"word": "item"}, {"symbol": "="}, {"numeric_literal": "/literals/2"},
        ])
        valid = len(literals) == 3 and source["sql"] == (
            f"UPDATE benchmark_entries SET value={literals[0]} WHERE case_ordinal={literals[1]} AND item={literals[2]}"
        )
    if not valid or target["sql_shape"] != shape:
        raise RuntimeError(f"Wrong MySQL statement or predicate at ordinal {ordinal}")


def semantic_evidence(report, report_path, fixture, clock_window):
    """Only the serial benchmark has one independently verifiable operation per position."""
    workload = fixture["workload"]
    protocol = workload.split("-", 1)[0]
    count = fixture["cases"] * fixture["queries"]
    summary = report["dependency_protocols"][protocol]
    reconciliation = report["batch_reconciliation"]
    if (not report["complete"] or not report["finalized"]
            or summary["matched_count"] != count or summary["unmatched_count"] or summary["unused_case"]
            or summary["unused_global_count"] or reconciliation["actual_unmatched_or_unsafe"]
            or not reconciliation["execution_complete"] or not reconciliation["complete_source_scope"]
            or not reconciliation["dependency_inventory_verified"] or not reconciliation["source_capture_complete"]
            or reconciliation["source_inventory"]["total_mandatory"] != count
            or any(reconciliation["unused_run_dependencies"].values())):
        raise RuntimeError("Synthetic Replay did not reconcile every mandatory Source operation")
    if (reconciliation["provisional_hypotheses_used"] or report.get("dependency_pre_matches")
            or report.get("dependency_hypothesis_coverage_error") or report.get("target_observation_coverage_error")):
        raise RuntimeError("Synthetic Replay has tentative rules or incomplete Target evidence")
    cases = [{"case_id": case["case_id"], "status": case["status"]} for case in report["cases"]]
    if cases != [{"case_id": case, "status": "ended"} for case in fixture["case_ids"]]:
        raise RuntimeError("Synthetic Replay did not finish every Case in order")
    witnesses = report["policy_witnesses"]
    coverage = {k: witnesses[k] for k in ("complete", "sealed", "omitted", "observed", "recorded")}
    if (not coverage["complete"] or not coverage["sealed"] or coverage["omitted"]
            or coverage["observed"] != count or coverage["recorded"] != count):
        raise RuntimeError("Expected one protected observation per serial request")
    output = subprocess.check_output([fixture_tool(), "observations", report_path])
    observations = output.splitlines()
    if len(observations) != count:
        raise RuntimeError("Unexpected number of authenticated Target observations")

    decisions = []
    with Path(fixture["locations"]).open("rb") as rows:
        for ordinal, (raw, observation) in enumerate(zip(rows, observations, strict=True)):
            original, actual = json.loads(raw), json.loads(observation)
            source, metadata = original["event"], actual["metadata"]
            capture = source["capture"]
            case_id = fixture["case_ids"][ordinal // fixture["queries"]]
            if (capture["attribution"]["origin_case_id"] != case_id or metadata["case_id"] != case_id
                    or metadata["operation"] != protocol or metadata["surface"] != "dependency.request"
                    or metadata["role"] != "independent_target_observation"):
                raise RuntimeError(f"Source or Target ownership mismatch at ordinal {ordinal}")
            verify_request(source, actual["event"], workload, ordinal, clock_window)
            # Bind verified operations to the physical Source and keep timestamps
            # and generated values out of cross-run equality checks.
            decisions.append({"case_id": case_id, "command": source["command"],
                              "reference": capture["protocol_ref"], "source": original["locator"]})
    semantic = {"cases": cases, "verified_requests": decisions, "coverage": coverage,
                "unmatched": summary["unmatched"], "unused": summary["unused_case"],
                "dependency_inventory_verified": reconciliation["dependency_inventory_verified"]}
    return semantic, hashlib.sha256(json_bytes(semantic)).hexdigest()
