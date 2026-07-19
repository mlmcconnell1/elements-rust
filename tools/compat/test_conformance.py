#!/usr/bin/env python3
"""Regression tests for the field-aware compatibility comparator."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from conformance import Capture, compare


class ConformanceComparisonTests(unittest.TestCase):
    def capture(
        self,
        directory: Path,
        case_id: str,
        tier: str,
        value: Any,
    ) -> Capture:
        encoded = (json.dumps(value, sort_keys=True) + "\n").encode()
        artifact = directory / f"{case_id}.normalized"
        artifact.write_bytes(encoded)
        case = {
            "id": case_id,
            "comparison_tier": tier,
            "normalization": "json-v1",
            "exit_code": 0,
            "normalized": {
                "file": artifact.name,
                "sha256": hashlib.sha256(encoded).hexdigest(),
            },
        }
        return Capture(
            path=directory / "manifest.json",
            document={
                "format_version": "1",
                "normalization_version": "1",
                "cases": [case],
            },
        )

    def compare_values(
        self,
        case_id: str,
        tier: str,
        expected: Any,
        actual: Any,
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            reference_directory = root / "reference"
            candidate_directory = root / "candidate"
            reference_directory.mkdir()
            candidate_directory.mkdir()
            reference = self.capture(reference_directory, case_id, tier, expected)
            candidate = self.capture(candidate_directory, case_id, tier, actual)
            return compare(reference, candidate)

    def test_approved_cycle_metadata_is_additive(self) -> None:
        expected = {
            "cycle_count": 1,
            "cycle_entries": [{"node_ids": ["file:a", "file:b"]}],
            "cycles": [["file:a", "file:b"]],
        }
        actual = {
            **expected,
            "truncated": False,
            "cycle_entries": [
                {
                    **expected["cycle_entries"][0],
                    "granularity": "file",
                    "interpretation": "file_dependency_scc",
                    "relation_kinds": ["direct_import"],
                }
            ],
        }
        self.assertEqual(
            self.compare_values("selfhost-cycles", "semantic", expected, actual),
            [],
        )

    def test_approved_projection_still_detects_contract_drift(self) -> None:
        errors = self.compare_values(
            "minimal-layers",
            "semantic",
            {"total_nodes": 4, "layers": []},
            {"total_nodes": 5, "layers": [], "truncated": False},
        )
        self.assertEqual(
            errors,
            ["minimal-layers.normalized.total_nodes: expected 4, got 5"],
        )

    def test_selfhost_rollup_projects_only_documented_differences(self) -> None:
        expected = {
            "total_nodes": 100,
            "subsystems": [{"label": str(index)} for index in range(7)],
        }
        actual = {
            "total_nodes": 20,
            "total_subsystems": 7,
            "truncated_sections": ["subsystems"],
            "subsystems": [
                {"label": str(index), "projected_nodes": 2, "fallback_nodes": 0}
                for index in range(5)
            ],
        }
        self.assertEqual(
            self.compare_values("selfhost-rollup", "semantic", expected, actual),
            [],
        )

    def test_unprofiled_semantic_case_keeps_hash_equality(self) -> None:
        errors = self.compare_values(
            "minimal-node",
            "semantic",
            {"id": "file:a"},
            {"id": "file:a", "new_field": True},
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("minimal-node.normalized: expected", errors[0])

    def test_exact_case_keeps_hash_equality(self) -> None:
        errors = self.compare_values(
            "minimal-cycles",
            "exact",
            {"cycles": []},
            {"cycles": [], "truncated": False},
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("minimal-cycles.normalized: expected", errors[0])


if __name__ == "__main__":
    unittest.main()
