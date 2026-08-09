#!/usr/bin/env python3
"""Measure complete agent workflows, response density, and semantic coverage.

This is intentionally separate from the session latency/RSS benchmark.  It
records the work an agent would have to perform across the six representative
CLI workflows, including the handoffs between commands.  The harness uses
only the Python standard library and writes no files in the measured
repository; mutation scenarios run in temporary Git fixtures.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BINARY = ROOT / "target/debug/elements-rust"
DEFAULT_BASELINE = ROOT / "testdata/agent-workflows/baseline.json"
HIGH_FAN_IN_PATH = "crates/elements-app/src/workflow_v6.rs"


def sha256_bytes(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def git(root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(
        ["git", "-C", str(root), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if check and result.returncode:
        raise RuntimeError(result.stderr.decode(errors="replace"))
    return result


def git_commit(root: Path, message: str) -> None:
    git(root, "add", ".")
    git(root, "commit", "-qm", message)


def write_fixture(root: Path, files: dict[str, str]) -> None:
    for relative, contents in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)


def make_fixture(binary: Path, files: dict[str, str]) -> tempfile.TemporaryDirectory[str]:
    temporary = tempfile.TemporaryDirectory(prefix="elements-agent-workflow-")
    root = Path(temporary.name)
    write_fixture(
        root,
        {
            "Cargo.toml": (
                "[package]\nname = 'agent_workflow_fixture'\nversion = '0.1.0'\n"
                "edition = '2024'\n"
            ),
            **files,
        },
    )
    git(root, "init", "-q")
    git(root, "config", "user.email", "agent-workflow-benchmark@example.com")
    git(root, "config", "user.name", "Agent Workflow Benchmark")
    git_commit(root, "fixture source")
    run_setup(binary, root, ["init", "--repo", str(root), "--project-id", "project:benchmark"])
    run_setup(binary, root, ["scaffold", "--repo", str(root)])
    git_commit(root, "fixture authority")
    return temporary


def run_setup(binary: Path, root: Path, args: list[str]) -> bytes:
    result = subprocess.run(
        [str(binary), *args],
        cwd=root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(
            f"setup command failed: {' '.join(args)}\n"
            f"{result.stderr.decode(errors='replace')}"
        )
    return result.stdout


def freshness_values(value: Any) -> list[str]:
    values: list[str] = []
    if isinstance(value, dict):
        freshness = value.get("freshness")
        if isinstance(freshness, dict):
            for key in ("state", "status", "code"):
                if isinstance(freshness.get(key), str):
                    values.append(freshness[key])
        for child in value.values():
            values.extend(freshness_values(child))
    elif isinstance(value, list):
        for child in value:
            values.extend(freshness_values(child))
    return sorted(set(values))


def unresolved_values(value: Any) -> list[str]:
    values: list[str] = []
    if isinstance(value, dict):
        for key, child in value.items():
            if "unresolved" in key or key in {"resolved", "identity_state"}:
                if isinstance(child, (str, bool, int)):
                    values.append(f"{key}={child}")
                elif isinstance(child, list):
                    values.append(f"{key}={len(child)}")
            values.extend(unresolved_values(child))
    elif isinstance(value, list):
        for child in value:
            values.extend(unresolved_values(child))
    return sorted(set(values))


def omitted_count(value: Any) -> int:
    if not isinstance(value, dict):
        return 0
    total = 0
    omissions = value.get("omissions")
    if isinstance(omissions, list):
        total += len(omissions)
    for key in ("omission_count", "omitted_count"):
        if isinstance(value.get(key), int):
            total += value[key]
    return total


def is_bounded(value: Any) -> bool:
    if not isinstance(value, dict):
        return True
    bounds = value.get("bounds")
    if isinstance(bounds, dict) and bounds.get("truncated") is True:
        return False
    page = value.get("page")
    if isinstance(page, dict) and page.get("has_more") is True:
        return False
    if isinstance(value.get("truncated"), bool) and value["truncated"]:
        return False
    return all(is_bounded(child) for child in value.values())


def complete(value: Any) -> bool:
    return is_bounded(value) and omitted_count(value) == 0


@dataclass
class CommandRecord:
    command: list[str]
    input_bytes: int
    output_bytes: int
    approximate_input_tokens: int
    approximate_output_tokens: int
    elapsed_ms: float
    retries: int
    output_witness: str
    response: Any = field(repr=False)

    def as_json(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "input_bytes": self.input_bytes,
            "output_bytes": self.output_bytes,
            "approximate_input_tokens": self.approximate_input_tokens,
            "approximate_output_tokens": self.approximate_output_tokens,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "retries": self.retries,
            "output_witness": self.output_witness,
        }


class Runner:
    def __init__(self, binary: Path, root: Path):
        self.binary = binary
        self.root = root
        self.commands: list[CommandRecord] = []

    def timed_json(self, args: list[str], input_value: Any | None = None) -> Any:
        encoded_input = b"" if input_value is None else json_bytes(input_value) + b"\n"
        command_input_bytes = len(encoded_input) + sum(len(argument.encode()) + 1 for argument in args)
        started = time.perf_counter()
        result = subprocess.run(
            [str(self.binary), *args],
            cwd=self.root,
            input=encoded_input,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        elapsed_ms = (time.perf_counter() - started) * 1000
        if result.returncode:
            raise RuntimeError(
                f"command failed ({result.returncode}): {' '.join(args)}\n"
                f"{result.stderr.decode(errors='replace')}"
            )
        try:
            response = json.loads(result.stdout)
        except json.JSONDecodeError as error:
            raise RuntimeError(
                f"command returned non-JSON output: {' '.join(args)}\n"
                f"{result.stdout[:500]!r}"
            ) from error
        self.commands.append(
            CommandRecord(
                command=args,
                input_bytes=command_input_bytes,
                output_bytes=len(result.stdout),
                approximate_input_tokens=(command_input_bytes + 3) // 4,
                approximate_output_tokens=(len(result.stdout) + 3) // 4,
                elapsed_ms=elapsed_ms,
                retries=0,
                output_witness=sha256_bytes(result.stdout),
                response=response,
            )
        )
        return response

    def timed_text(self, args: list[str], input_value: Any | None = None) -> str:
        encoded_input = b"" if input_value is None else json_bytes(input_value) + b"\n"
        command_input_bytes = len(encoded_input) + sum(len(argument.encode()) + 1 for argument in args)
        started = time.perf_counter()
        result = subprocess.run(
            [str(self.binary), *args],
            cwd=self.root,
            input=encoded_input,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        elapsed_ms = (time.perf_counter() - started) * 1000
        if result.returncode:
            raise RuntimeError(
                f"command failed ({result.returncode}): {' '.join(args)}\n"
                f"{result.stderr.decode(errors='replace')}"
            )
        response = result.stdout.decode(errors="replace")
        self.commands.append(
            CommandRecord(
                command=args,
                input_bytes=command_input_bytes,
                output_bytes=len(result.stdout),
                approximate_input_tokens=(command_input_bytes + 3) // 4,
                approximate_output_tokens=(len(result.stdout) + 3) // 4,
                elapsed_ms=elapsed_ms,
                retries=0,
                output_witness=sha256_bytes(result.stdout),
                response=response,
            )
        )
        return response

    def input_witness(self, extra: Any) -> str:
        tracked = git(self.root, "rev-parse", "HEAD").stdout.strip()
        material = {"head": tracked.decode(), "extra": extra}
        for relative in (".elements/elements.scaffold.jsonl", ".elements/elements.registry.jsonl"):
            path = self.root / relative
            if path.is_file():
                material[relative] = sha256_file(path)
        return sha256_bytes(json_bytes(material))


def summarize(
    name: str,
    runner: Runner,
    responses: list[Any],
    *,
    copied_ids: int = 0,
    copied_witnesses: int = 0,
    manual_json_fields: int = 0,
    completeness: dict[str, Any] | None = None,
    notes: dict[str, Any] | None = None,
    input_extra: Any = None,
) -> dict[str, Any]:
    commands = runner.commands
    output_material = "\n".join(record.output_witness for record in commands).encode()
    return {
        "name": name,
        "command_count": len(commands),
        "input_bytes": sum(record.input_bytes for record in commands),
        "output_bytes": sum(record.output_bytes for record in commands),
        "approximate_input_tokens": sum(record.approximate_input_tokens for record in commands),
        "approximate_output_tokens": sum(record.approximate_output_tokens for record in commands),
        "elapsed_ms": round(sum(record.elapsed_ms for record in commands), 3),
        "retries": sum(record.retries for record in commands),
        "copied_ids": copied_ids,
        "copied_witnesses": copied_witnesses,
        "manual_json_fields": manual_json_fields,
        "completeness": completeness or {
            "complete": all(complete(response) for response in responses),
            "bounded": all(is_bounded(response) for response in responses),
            "omissions": sum(omitted_count(response) for response in responses),
        },
        "freshness": sorted({state for response in responses for state in freshness_values(response)}),
        "unresolved_identity": sorted(
            {state for response in responses for state in unresolved_values(response)}
        ),
        "input_witness": runner.input_witness(input_extra),
        "output_witness": sha256_bytes(output_material),
        "commands": [record.as_json() for record in commands],
        "notes": notes or {},
    }


def scenario_orientation(binary: Path, root: Path) -> dict[str, Any]:
    runner = Runner(binary, root)
    summary = runner.timed_json(["summary", "--repo", str(root)])
    node = runner.timed_json(["node", HIGH_FAN_IN_PATH, "--repo", str(root), "--compact"])
    return summarize(
        "orientation_exact_node",
        runner,
        [summary, node],
        completeness={
            "complete": complete(summary) and complete(node),
            "bounded": is_bounded(summary) and is_bounded(node),
            "omissions": omitted_count(summary) + omitted_count(node),
        },
        notes={"exact_path": HIGH_FAN_IN_PATH, "node_id": node["result"]["id"]},
        input_extra={"path": HIGH_FAN_IN_PATH},
    )


def scenario_fan_in(binary: Path, root: Path) -> dict[str, Any]:
    runner = Runner(binary, root)
    node = runner.timed_json(
        ["node", HIGH_FAN_IN_PATH, "--repo", str(root), "--compact", "--limit", "128"]
    )
    result = node["result"]
    return summarize(
        "high_fan_in_dependent_discovery",
        runner,
        [node],
        completeness={
            "complete": complete(node),
            "bounded": is_bounded(node),
            "omissions": omitted_count(node),
            "dependent_total": result.get("total_reverse_dependencies", 0),
            "dependent_returned": len(result.get("reverse_dependencies", [])),
        },
        notes={"node_id": result["id"], "fan_in": result.get("fan_in", 0)},
        input_extra={"path": HIGH_FAN_IN_PATH, "limit": 128},
    )


def source_change_refs(root: Path) -> tuple[str, str]:
    head = git(root, "log", "-1", "--format=%H", "--", HIGH_FAN_IN_PATH).stdout.decode().strip()
    base = git(root, "rev-parse", f"{head}^").stdout.decode().strip()
    return base, head


def scenario_registered_impact(binary: Path, root: Path) -> dict[str, Any]:
    base, head = source_change_refs(root)
    runner = Runner(binary, root)
    impact = runner.timed_json(
        [
            "impact",
            "--repo",
            str(root),
            "--base-ref",
            base,
            "--head-ref",
            head,
        ]
    )
    result = impact["result"]
    return summarize(
        "changed_registered_file_impact",
        runner,
        [impact],
        completeness={
            "complete": complete(impact),
            "bounded": is_bounded(impact),
            "omissions": omitted_count(impact),
            "changed_files": result["summary"]["files_changed"],
            "resolved_changed_files": result["summary"]["files_changed"]
            - result["summary"]["files_unresolved"],
        },
        notes={"base_ref": base, "head_ref": head, "changed_path": HIGH_FAN_IN_PATH},
        input_extra={"base_ref": base, "head_ref": head},
    )


def scenario_unregistered(binary: Path) -> dict[str, Any]:
    temporary = make_fixture(
        binary,
        {
            "src/lib.rs": "pub mod consumer;\n",
            "src/consumer.rs": "pub fn consumer() {}\n",
        },
    )
    try:
        root = Path(temporary.name)
        write_fixture(root, {"src/new.rs": "pub fn new_unregistered() {}\n"})
        git_commit(root, "unregistered source")
        runner = Runner(binary, root)
        impact = runner.timed_json(
            ["impact", "--repo", str(root), "--base-ref", "HEAD^", "--head-ref", "HEAD"]
        )
        result = impact["result"]
        return summarize(
            "new_unregistered_file_analysis",
            runner,
            [impact],
            completeness={
                "complete": complete(impact),
                "bounded": is_bounded(impact),
                "omissions": omitted_count(impact),
                "unresolved_files": result["summary"]["files_unresolved"],
            },
            notes={"changed_path": "src/new.rs", "fixture": "temporary-git-repository"},
            input_extra={"changed_path": "src/new.rs"},
        )
    finally:
        temporary.cleanup()


def scenario_review(binary: Path) -> dict[str, Any]:
    temporary = make_fixture(binary, {"src/lib.rs": "pub fn api() {}\n"})
    try:
        root = Path(temporary.name)
        runner = Runner(binary, root)
        responses: list[Any] = []
        assertion_ids: list[str] = []
        copied_witnesses = 0
        for index in range(4):
            assertion_id = f"plan:benchmark-{index}"
            plan = runner.timed_json(
                [
                    "plan",
                    "--repo",
                    str(root),
                    "--node-id",
                    assertion_id,
                    "--node-name",
                    f"Benchmark assertion {index}",
                    "--project-id",
                    "project:benchmark",
                    "--actor",
                    "user:architect",
                    "--recorded-at",
                    f"2026-08-09T00:0{index}:00Z",
                ]
            )
            digest = plan["plan_digest"]
            approve = runner.timed_json(
                [
                    "approve",
                    digest,
                    "--repo",
                    str(root),
                    "--actor",
                    "user:architect",
                    "--reason",
                    "benchmark review",
                    "--decided-at",
                    f"2026-08-09T01:0{index}:00Z",
                ]
            )
            apply = runner.timed_json(
                [
                    "apply",
                    digest,
                    "--repo",
                    str(root),
                    "--actor",
                    "user:architect",
                    "--applied-at",
                    f"2026-08-09T02:0{index}:00Z",
                ]
            )
            responses.extend((plan, approve, apply))
            assertion_ids.append(assertion_id)
            copied_witnesses += 2
        return summarize(
            "four_assertion_proposal_review",
            runner,
            responses,
            copied_ids=4,
            copied_witnesses=copied_witnesses,
            completeness={
                "complete": all(response.get("status") in {None, "recorded", "applied"} for response in responses),
                "bounded": True,
                "omissions": 0,
                "assertions_reviewed": len(assertion_ids),
            },
            notes={"assertion_ids": assertion_ids, "review_decision": "accept"},
            input_extra={"assertion_ids": assertion_ids},
        )
    finally:
        temporary.cleanup()


def scenario_refresh_reconcile(binary: Path) -> dict[str, Any]:
    temporary = make_fixture(binary, {"src/lib.rs": "pub fn before() {}\n"})
    try:
        root = Path(temporary.name)
        write_fixture(root, {"src/lib.rs": "pub fn after_implementation() {}\n"})
        runner = Runner(binary, root)
        scaffold = runner.timed_text(["scaffold", "--repo", str(root)])
        reconcile = runner.timed_json(["reconcile", "--repo", str(root)])
        return summarize(
            "refresh_plus_reconciliation",
            runner,
            [scaffold, reconcile],
            completeness={
                "complete": complete(reconcile),
                "bounded": is_bounded(reconcile),
                "omissions": omitted_count(reconcile),
                "reconcile_has_more": reconcile.get("page", {}).get("has_more", False),
            },
            notes={
                "changed_path": "src/lib.rs",
                "reconcile_items": len(reconcile.get("items", [])),
            },
            input_extra={"changed_path": "src/lib.rs"},
        )
    finally:
        temporary.cleanup()


def run(binary: Path, root: Path) -> dict[str, Any]:
    if not binary.is_file():
        raise RuntimeError(f"Elements binary not found: {binary}")
    scenarios = [
        scenario_orientation(binary, root),
        scenario_fan_in(binary, root),
        scenario_registered_impact(binary, root),
        scenario_unregistered(binary),
        scenario_review(binary),
        scenario_refresh_reconcile(binary),
    ]
    return {
        "schema_version": "elements.agent-workflow-benchmark/1.0",
        "environment": {
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "platform": platform.platform(),
            "python": platform.python_version(),
            "rustc": subprocess.check_output(["rustc", "--version"], text=True).strip(),
            "cpu_count": os.cpu_count(),
            "repository": str(root),
            "repository_head": git(root, "rev-parse", "HEAD").stdout.decode().strip(),
            "binary": str(binary),
            "binary_witness": sha256_file(binary),
        },
        "scenarios": scenarios,
    }


def check_against_baseline(current: dict[str, Any], baseline: dict[str, Any]) -> list[str]:
    baseline_by_name = {scenario["name"]: scenario for scenario in baseline["scenarios"]}
    problems: list[str] = []
    for scenario in current["scenarios"]:
        previous = baseline_by_name.get(scenario["name"])
        if previous is None:
            problems.append(f"missing baseline scenario: {scenario['name']}")
            continue
        limits = {
            "command_count": previous["command_count"],
            "retries": previous["retries"],
            "output_bytes": max(previous["output_bytes"] * 2, previous["output_bytes"] + 1024),
            "approximate_output_tokens": max(
                previous["approximate_output_tokens"] * 2,
                previous["approximate_output_tokens"] + 256,
            ),
            "elapsed_ms": max(previous["elapsed_ms"] * 4, previous["elapsed_ms"] + 250),
        }
        for field_name, limit in limits.items():
            if scenario[field_name] > limit:
                problems.append(
                    f"{scenario['name']} {field_name}: "
                    f"{scenario[field_name]} > fixture limit {limit}"
                )
        if not scenario["completeness"].get("bounded", False):
            problems.append(f"{scenario['name']} response is not bounded")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    parser.add_argument("--write-baseline", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    binary = args.binary if args.binary.is_absolute() else ROOT / args.binary
    report = run(binary.resolve(), args.repo.resolve())
    encoded = json.dumps(report, indent=2) + "\n"
    print(encoded, end="")
    if args.write_baseline:
        args.baseline.parent.mkdir(parents=True, exist_ok=True)
        args.baseline.write_text(encoded)
    if args.check:
        if not args.baseline.is_file():
            raise RuntimeError(f"baseline not found: {args.baseline}")
        problems = check_against_baseline(report, json.loads(args.baseline.read_text()))
        if problems:
            print("benchmark regression:\n- " + "\n- ".join(problems), file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
