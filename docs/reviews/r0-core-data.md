# R0 core data review

Review baseline: `elements-rust` commit `17cd94ef8866cf88655245527a1b343ffe2a4b4c`.

## Scope demonstrated

The Rust data layer now:

- decodes and validates all 13 current CCSM record variants;
- preserves unknown extension fields and every typed record in the model;
- streams JSONL with located aggregate diagnostics and deterministic output;
- indexes IDs, paths, semantic locators, containment, and dependencies;
- resolves annotation overlays without mutating canonical topology;
- records inheritance conflicts and provenance paths;
- loads, validates, resolves, mints, and persists stable registry identities;
- constructs deterministic dependency and containment graph projections.

The pinned fixtures were copied from the Go implementation and retain source
provenance and hashes in `testdata/ccsm/README.md`.

## Evidence

Command:

```bash
cargo test --locked -p elements-core --test core_conformance -- --nocapture
```

Result: six of six tests passed. They cover byte-stable JSONL round trips,
malformed and unsupported versions, complete deterministic indexes, registry
identity across persistence, direct and inherited overlays, and repeated-run
determinism. A warm local run completed in 0.09 seconds with 36,980 KiB maximum
resident memory for the Cargo test process.

Pinned input hashes:

```text
5c5b0fffaca3c8ee1706f5fd19de1550eed9b41fd18c692a67375a8d29e428be  declarations.jsonl
8726c1abc744538edf977685cdddebdac673ee02db51c45fab088b84c72dee50  minimal.jsonl
bebef660618f5875d0c3621f229562373bad3d4c141c956cb80def89f24dd8e8  selfhost-slice.jsonl
```

The full workspace formatting, Clippy-with-warnings-denied, tests, build,
baseline integrity, semantic harness, dependency policy, and vulnerability
audit also passed immediately before this review.

## Review conclusion

The R0 core data layer can load current Go-produced canonical artifacts and
produce stable normalized models, overlays, registry resolutions, and graph
inputs. Robot-output parity is intentionally evaluated later at the installed
binary R0 gate; this review establishes the data semantics beneath it.
