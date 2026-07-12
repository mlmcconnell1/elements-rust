#!/usr/bin/env python3
"""Validate and compare versioned architecture compatibility manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SHA256 = re.compile(r"^[0-9a-f]{64}$")
SUPPORTED_TIERS = {"exact", "semantic", "diagnostic", "intentional"}
SUPPORTED_NORMALIZATIONS = {"json-v1", "text-v1"}
ARTIFACT_KEYS = ("stdout", "stderr", "normalized")


class ConformanceError(Exception):
    """A malformed manifest or incompatible capture."""


@dataclass(frozen=True)
class Capture:
    path: Path
    document: dict[str, Any]

    @property
    def directory(self) -> Path:
        return self.path.parent

    @property
    def cases(self) -> dict[str, dict[str, Any]]:
        return {case["id"]: case for case in self.document["cases"]}


def fail(message: str) -> None:
    raise ConformanceError(message)


def require_string(value: Any, location: str) -> str:
    if not isinstance(value, str) or not value:
        fail(f"{location}: expected non-empty string")
    return value


def require_integer(value: Any, location: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        fail(f"{location}: expected integer")
    return value


def require_sha(value: Any, location: str) -> str:
    digest = require_string(value, location)
    if not SHA256.fullmatch(digest):
        fail(f"{location}: expected lowercase SHA-256 digest")
    return digest


def safe_relative_path(value: Any, location: str) -> Path:
    path = Path(require_string(value, location))
    if path.is_absolute() or ".." in path.parts or path == Path("."):
        fail(f"{location}: artifact path must be a safe relative path")
    return path


def hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_artifact(directory: Path, artifact: Any, location: str) -> Path:
    if not isinstance(artifact, dict):
        fail(f"{location}: expected object")
    path = directory / safe_relative_path(artifact.get("file"), f"{location}.file")
    expected = require_sha(artifact.get("sha256"), f"{location}.sha256")
    if not path.is_file():
        fail(f"{location}: missing artifact {path}")
    actual = hash_file(path)
    if actual != expected:
        fail(f"{location}: hash mismatch for {path.name}: expected {expected}, got {actual}")
    return path


def load_capture(path: Path) -> Capture:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        fail(f"{path}: cannot read manifest: {error}")
    if not isinstance(document, dict):
        fail(f"{path}: manifest must be a JSON object")
    for key in ("format_version", "normalization_version"):
        if require_string(document.get(key), key) != "1":
            fail(f"{key}: unsupported version {document.get(key)!r}")
    reference = document.get("reference")
    if not isinstance(reference, dict):
        fail("reference: expected object")
    for key in ("repository", "commit", "build_command"):
        require_string(reference.get(key), f"reference.{key}")
    require_sha(reference.get("binary_sha256"), "reference.binary_sha256")

    cases = document.get("cases")
    if not isinstance(cases, list) or not cases:
        fail("cases: expected non-empty array")
    seen_ids: set[str] = set()
    seen_files: set[Path] = set()
    directory = path.parent
    for index, case in enumerate(cases):
        location = f"cases[{index}]"
        if not isinstance(case, dict):
            fail(f"{location}: expected object")
        case_id = require_string(case.get("id"), f"{location}.id")
        if case_id in seen_ids:
            fail(f"{location}.id: duplicate case {case_id!r}")
        seen_ids.add(case_id)
        tier = require_string(case.get("comparison_tier"), f"{location}.comparison_tier")
        if tier not in SUPPORTED_TIERS:
            fail(f"{location}.comparison_tier: unsupported tier {tier!r}")
        normalization = require_string(case.get("normalization"), f"{location}.normalization")
        if normalization not in SUPPORTED_NORMALIZATIONS:
            fail(f"{location}.normalization: unsupported mode {normalization!r}")
        require_string(case.get("cwd"), f"{location}.cwd")
        require_string(case.get("command"), f"{location}.command")
        exit_code = require_integer(case.get("exit_code"), f"{location}.exit_code")
        if exit_code < 0 or exit_code > 255:
            fail(f"{location}.exit_code: expected value from 0 through 255")
        inputs = case.get("inputs")
        if not isinstance(inputs, list):
            fail(f"{location}.inputs: expected array")
        for input_index, input_record in enumerate(inputs):
            input_location = f"{location}.inputs[{input_index}]"
            if not isinstance(input_record, dict):
                fail(f"{input_location}: expected object")
            require_string(input_record.get("path"), f"{input_location}.path")
            require_sha(input_record.get("sha256"), f"{input_location}.sha256")
        for key in ARTIFACT_KEYS:
            artifact_path = verify_artifact(directory, case.get(key), f"{location}.{key}")
            if artifact_path in seen_files:
                fail(f"{location}.{key}: artifact is shared by multiple fields or cases")
            seen_files.add(artifact_path)
        # json-v1 deliberately falls back to normalized stderr when a failed
        # command produced no JSON stdout; only successful captures promise a
        # JSON normalized artifact.
        if normalization == "json-v1" and exit_code == 0:
            normalized = directory / safe_relative_path(case["normalized"]["file"], f"{location}.normalized.file")
            try:
                json.loads(normalized.read_text(encoding="utf-8"))
            except json.JSONDecodeError as error:
                fail(f"{location}.normalized: json-v1 artifact is not JSON: {error}")
    return Capture(path=path, document=document)


def compare(reference: Capture, candidate: Capture) -> list[str]:
    errors: list[str] = []
    for key in ("format_version", "normalization_version"):
        if reference.document[key] != candidate.document[key]:
            errors.append(f"{key}: reference {reference.document[key]!r}, candidate {candidate.document[key]!r}")
    expected_cases = reference.cases
    actual_cases = candidate.cases
    missing = sorted(expected_cases.keys() - actual_cases.keys())
    extra = sorted(actual_cases.keys() - expected_cases.keys())
    if missing:
        errors.append(f"candidate is missing cases: {', '.join(missing)}")
    if extra:
        errors.append(f"candidate has unexpected cases: {', '.join(extra)}")
    for case_id in sorted(expected_cases.keys() & actual_cases.keys()):
        expected = expected_cases[case_id]
        actual = actual_cases[case_id]
        for key in ("comparison_tier", "normalization", "exit_code"):
            if expected[key] != actual[key]:
                errors.append(f"{case_id}.{key}: expected {expected[key]!r}, got {actual[key]!r}")
        expected_hash = expected["normalized"]["sha256"]
        actual_hash = actual["normalized"]["sha256"]
        # Intentional deviations remain structurally validated and must keep
        # the same normalization and exit status; only their decision-logged
        # normalized bytes are exempt from equality.
        if expected["comparison_tier"] != "intentional" and expected_hash != actual_hash:
            errors.append(f"{case_id}.normalized: expected {expected_hash}, got {actual_hash}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path, help="reference manifest to validate")
    parser.add_argument("candidate", type=Path, nargs="?", help="optional Rust or protocol capture manifest")
    arguments = parser.parse_args()
    try:
        reference = load_capture(arguments.reference.resolve())
        if arguments.candidate is None:
            print(f"validated {len(reference.cases)} cases in {reference.path}")
            return 0
        candidate = load_capture(arguments.candidate.resolve())
        differences = compare(reference, candidate)
        if differences:
            print("conformance failed:", file=sys.stderr)
            for difference in differences:
                print(f"  - {difference}", file=sys.stderr)
            return 1
        print(f"conformance passed for {len(reference.cases)} cases")
        return 0
    except ConformanceError as error:
        print(f"conformance error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
