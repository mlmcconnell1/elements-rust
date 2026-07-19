#!/usr/bin/env python3
"""Reproducible latency/RSS budget harness for the framed viewer session."""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path


BUDGETS_MS = {
    "startup": 500.0,
    "open:minimal": 250.0,
    "open:self-host": 2_000.0,
    "open:large": 4_000.0,
    "hierarchy": 750.0,
    "node": 750.0,
    "search": 1_500.0,
    "graph": 2_500.0,
    "refresh": 4_000.0,
    "cancel": 250.0,
    "burst": 5_000.0,
}
MAX_RSS_MIB = 768.0
MAX_REPEAT_GROWTH_MIB = 48.0
DEFAULT_LARGE_NODES = 5_000
DEFAULT_REPEAT = 200


def frame(message: dict) -> bytes:
    payload = json.dumps(message, separators=(",", ":")).encode()
    return f"Content-Length: {len(payload)}\r\n\r\n".encode() + payload


class Session:
    def __init__(self, binary: Path, cwd: Path):
        started = time.perf_counter()
        self.process = subprocess.Popen(
            [str(binary)], cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, bufsize=0,
        )
        self.next_id = 1
        self.startup_spawn_ms = (time.perf_counter() - started) * 1000

    def send(self, method: str, params: dict, request_id: int | None = None) -> int:
        if request_id is None:
            request_id = self.next_id
            self.next_id += 1
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if request_id is not None:
            message["id"] = request_id
        assert self.process.stdin is not None
        self.process.stdin.write(frame(message))
        self.process.stdin.flush()
        return request_id

    def read(self) -> dict:
        assert self.process.stdout is not None
        headers: dict[str, str] = {}
        while True:
            line = self.process.stdout.readline()
            if not line:
                stderr = self.process.stderr.read().decode() if self.process.stderr else ""
                raise RuntimeError(f"session exited before response: {stderr}")
            if line in (b"\r\n", b"\n"):
                break
            name, value = line.decode().split(":", 1)
            headers[name.lower()] = value.strip()
        remaining = int(headers["content-length"])
        chunks = []
        while remaining:
            chunk = self.process.stdout.read(remaining)
            if not chunk:
                raise RuntimeError("session exited during response body")
            chunks.append(chunk)
            remaining -= len(chunk)
        payload = b"".join(chunks)
        return json.loads(payload)

    def request(self, method: str, params: dict) -> tuple[dict, float]:
        request_id = self.send(method, params)
        started = time.perf_counter()
        while True:
            message = self.read()
            if message.get("id") == request_id:
                elapsed = (time.perf_counter() - started) * 1000
                if "error" in message:
                    raise RuntimeError(f"{method}: {message['error']}")
                return message["result"], elapsed

    def rss_mib(self) -> float:
        status = Path(f"/proc/{self.process.pid}/status").read_text()
        for line in status.splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) / 1024
        raise RuntimeError("VmRSS unavailable")

    def close(self) -> None:
        try:
            if self.process.poll() is None:
                self.request("shutdown", {})
                self.send("exit", {}, request_id=None)
                assert self.process.stdin is not None
                self.process.stdin.close()
                self.process.wait(timeout=5)
        finally:
            if self.process.poll() is None:
                self.process.terminate()
                self.process.wait(timeout=5)


def write_large(path: Path, count: int) -> None:
    with path.open("w") as output:
        output.write(json.dumps({"record_type": "model", "id": "large", "name": "large", "version": "0.1.0"}) + "\n")
        for index in range(count):
            output.write(json.dumps({
                "record_type": "element", "id": f"n{index}", "kind": "file",
                "name": f"node-{index}", "language": "rust",
                "semantic_locator": {"kind": "file", "repo_relative_path": f"src/n{index}.rs"},
                "provenance": "extracted", "confidence": 1.0,
            }, separators=(",", ":")) + "\n")
        for index in range(count):
            for step in (1, 97):
                target = (index + step) % count
                output.write(json.dumps({
                    "record_type": "dependency", "id": f"d:{index}:{target}",
                    "source": f"n{index}", "target": f"n{target}", "kind": "import",
                    "provenance": "extracted", "confidence": 1.0,
                }, separators=(",", ":")) + "\n")


def initialize(session: Session) -> float:
    _, elapsed = session.request("initialize", {
        "protocol_name": "elements-viewer-session",
        "supported_versions": {"min": {"major": 1, "minor": 0}, "max": {"major": 1, "minor": 0}},
        "client": {"name": "session-benchmark", "version": "1"},
        "capabilities": {},
    })
    return session.startup_spawn_ms + elapsed


def benchmark_fixture(binary: Path, cwd: Path, label: str, fixture: Path, node_id: str, repeat: int) -> dict:
    session = Session(binary, cwd)
    metrics: dict[str, float | int | str | bool] = {"fixture": label, "input": str(fixture)}
    try:
        startup_samples = [initialize(session)]
        for _ in range(4):
            sample = Session(binary, cwd)
            try:
                startup_samples.append(initialize(sample))
            finally:
                sample.close()
        metrics["startup_ms"] = startup_samples[0]
        metrics["startup_p50_ms"] = statistics.median(startup_samples)
        metrics["startup_p95_ms"] = sorted(startup_samples)[-1]
        opened, metrics["open_ms"] = session.request("session/open", {"input": str(fixture)})
        session_id, revision = opened["session_id"], opened["revision"]
        view = {"session_id": session_id, "revision": revision, "scope": "all", "kinds": ["file"], "page_size": 200}
        hierarchy, metrics["hierarchy_ms"] = session.request("view/hierarchy", view)
        node, metrics["node_ms"] = session.request("view/node", {"session_id": session_id, "revision": revision, "id": node_id})
        search, metrics["search_ms"] = session.request("view/search", {**view, "query": "node" if label == "large" else ""})
        graph, metrics["graph_ms"] = session.request("view/graph", {**view, "root_id": None, "depth": 2})

        cancel_id = session.next_id
        session.next_id += 1
        session.send("$/cancelRequest", {"id": cancel_id}, request_id=None)
        started = time.perf_counter()
        session.send("view/search", {**view, "query": "superseded"}, request_id=cancel_id)
        while True:
            cancelled = session.read()
            if cancelled.get("id") == cancel_id:
                break
        metrics["cancel_ms"] = (time.perf_counter() - started) * 1000
        metrics["cancel_code"] = cancelled.get("error", {}).get("code")

        refreshed, metrics["refresh_ms"] = session.request("session/refresh", {"session_id": session_id})
        revision = refreshed["revision"]
        repeat_view = {**view, "revision": revision, "query": "node" if label == "large" else ""}
        rss_before = session.rss_mib()
        repeated = []
        peak = rss_before
        for _ in range(repeat):
            _, elapsed = session.request("view/search", repeat_view)
            repeated.append(elapsed)
            peak = max(peak, session.rss_mib())
        rss_after = session.rss_mib()
        metrics.update({
            "hierarchy_items": len(hierarchy["items"]),
            "hierarchy_truncated": hierarchy["truncated"],
            "node_dependencies": len(node["data"]["dependencies"]),
            "node_truncated": node["data"].get("truncated", False),
            "search_items": len(search["data"]["results"]),
            "search_truncated": search["truncated"],
            "graph_nodes": len(graph["data"]["nodes"]),
            "graph_edges": len(graph["data"]["edges"]),
            "repeat_count": repeat,
            "repeat_search_p50_ms": statistics.median(repeated),
            "repeat_search_p95_ms": sorted(repeated)[max(0, int(len(repeated) * .95) - 1)],
            "rss_before_repeat_mib": rss_before,
            "rss_after_repeat_mib": rss_after,
            "rss_peak_mib": peak,
            "rss_repeat_growth_mib": rss_after - rss_before,
        })
        burst_ids = [session.send("view/filters", {"session_id": session_id, "revision": revision}) for _ in range(80)]
        burst_started = time.perf_counter()
        replies = set()
        while len(replies) < len(burst_ids):
            message = session.read()
            if message.get("id") in burst_ids:
                replies.add(message["id"])
        metrics["burst_ms"] = (time.perf_counter() - burst_started) * 1000
        metrics["burst_requests"] = len(replies)
        return metrics
    finally:
        session.close()


def violations(result: dict) -> list[str]:
    problems = []
    label = result["fixture"]
    for operation in ("startup", "open", "hierarchy", "node", "search", "graph", "refresh", "cancel", "burst"):
        budget = BUDGETS_MS.get(f"{operation}:{label}", BUDGETS_MS.get(operation))
        actual = float(result[f"{operation}_ms"])
        if budget is not None and actual > budget:
            problems.append(f"{label} {operation}: {actual:.1f}ms > {budget:.1f}ms")
    if result["cancel_code"] != -32800:
        problems.append(f"{label} cancel did not return -32800")
    if float(result["rss_peak_mib"]) > MAX_RSS_MIB:
        problems.append(f"{label} RSS: {result['rss_peak_mib']:.1f}MiB > {MAX_RSS_MIB:.1f}MiB")
    if float(result["rss_repeat_growth_mib"]) > MAX_REPEAT_GROWTH_MIB:
        problems.append(f"{label} repeated-request growth: {result['rss_repeat_growth_mib']:.1f}MiB > {MAX_REPEAT_GROWTH_MIB:.1f}MiB")
    return problems


def lifecycle_probe(binary: Path, cwd: Path, fixture: Path) -> dict:
    session = Session(binary, cwd)
    try:
        initialize(session)
        opened, _ = session.request("session/open", {"input": str(fixture)})
        view = {"session_id": opened["session_id"], "revision": opened["revision"], "scope": "all", "kinds": ["file"], "page_size": 200, "query": "node"}
        work_id = session.send("view/search", view)
        shutdown_id = session.send("shutdown", {})
        started = time.perf_counter()
        order = []
        while len(order) < 2:
            message = session.read()
            if message.get("id") in (work_id, shutdown_id):
                order.append(message["id"])
        elapsed = (time.perf_counter() - started) * 1000
        session.send("exit", {}, request_id=None)
        assert session.process.stdin is not None
        session.process.stdin.close()
        session.process.wait(timeout=5)
        return {"work_then_shutdown_ids": order, "orderly": order == [work_id, shutdown_id] and session.process.returncode == 0, "elapsed_ms": elapsed}
    finally:
        if session.process.poll() is None:
            session.process.terminate()
            session.process.wait(timeout=5)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, default=Path("target/release/elements-session"))
    parser.add_argument("--elements-binary", type=Path, default=Path("target/release/elements-rust"))
    parser.add_argument("--large-nodes", type=int, default=DEFAULT_LARGE_NODES)
    parser.add_argument("--repeat", type=int, default=DEFAULT_REPEAT)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--no-enforce", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    binary = (root / args.binary).resolve() if not args.binary.is_absolute() else args.binary
    elements_binary = (root / args.elements_binary).resolve() if not args.elements_binary.is_absolute() else args.elements_binary
    if not binary.is_file() or not elements_binary.is_file():
        parser.error("release binaries missing; run cargo build --release --workspace --all-features")

    with tempfile.TemporaryDirectory(prefix="elements-session-bench-") as temporary:
        temp = Path(temporary)
        selfhost = temp / "selfhost.scaffold.jsonl"
        subprocess.run([str(elements_binary), "scaffold", "--repo", str(root), "--out", str(selfhost), "--registry", str(temp / "registry.jsonl")], check=True, stdout=subprocess.DEVNULL)
        large = temp / "large.scaffold.jsonl"
        write_large(large, args.large_nodes)
        fixtures = [
            ("minimal", root / "testdata/ccsm/minimal.jsonl", "file:pkg/loader/ccsm.go"),
            ("self-host", selfhost, "crates/elements-session-server/src/lib.rs"),
            ("large", large, "n0"),
        ]
        results = [benchmark_fixture(binary, root, label, path, node, args.repeat) for label, path, node in fixtures]
        lifecycle = lifecycle_probe(binary, root, large)

    report = {
        "schema_version": "1.0",
        "environment": {
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "platform": platform.platform(), "python": platform.python_version(),
            "rustc": subprocess.check_output(["rustc", "--version"], text=True).strip(),
            "cpu_count": os.cpu_count(), "binary": str(binary),
        },
        "budgets": {"latency_ms": BUDGETS_MS, "max_rss_mib": MAX_RSS_MIB, "max_repeat_growth_mib": MAX_REPEAT_GROWTH_MIB},
        "results": results,
        "lifecycle_probe": lifecycle,
    }
    encoded = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(encoded)
    print(encoded, end="")
    problems = [problem for result in results for problem in violations(result)]
    if not lifecycle["orderly"]:
        problems.append("work followed by shutdown did not drain in order and exit cleanly")
    if problems:
        print("budget violations:\n- " + "\n- ".join(problems), file=sys.stderr)
        return 0 if args.no_enforce else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
