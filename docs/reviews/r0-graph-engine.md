# R0 graph engine review

Review baseline: `elements-rust` commit `7c9ae45`.

## Semantics reviewed

- Dependency and containment relations use separate deterministic indexes.
- Forward/reverse adjacency preserves parallel canonical edge records.
- Induced subgraphs remove relations whose endpoints are not visible.
- Breadth-first traversal, shortest paths, and bounded reverse impact use stable
  canonical-ID neighbor ordering.
- SCC and cycle results are deterministic for isolated nodes, self-loops,
  parallel edges, acyclic graphs, and multi-node cycles.
- Topological sorting returns typed cycle components instead of partial order.
- Fan-in/fan-out, unique-neighbor metrics, hotspots, and bridges use documented
  score and ID tie breakers.
- Layer grouping, directional policy violations, subsystem rollups, entrypoints,
  bridges, and inspection order are bounded and deterministic.

## Correctness evidence

```bash
cargo test --locked -p elements-core analysis::
cargo test --locked -p elements-core graph::
```

All 13 analysis tests and all four graph tests passed. The wider workspace suite
also covers six pinned-Go core conformance cases and graph inputs derived from
canonical CCSM records.

## Scale evidence

```bash
cargo run --locked --release -p elements-core --example graph_scale -- 10000 4
```

The review run processed 10,000 nodes and 40,000 dependency edges in 0.60 seconds
wall time with 140,804 KiB maximum resident memory for the process. The sum of
the individually timed generation, model, graph, SCC, path, reverse closure,
metrics, layers, and rollup stages was under 0.46 seconds. The deterministic
result checksum was `09d80216a7d4333a`, matching the recorded baseline.

The separate 50,000-node/200,000-edge run documented in `docs/graph-scale.md`
exposed a recursive SCC stack overflow. SCC traversal was replaced by explicit
DFS frames and the same workload now completes with stable checksum
`f2f7468bdf18a89a`.

## Review conclusion

The graph engine is suitable for R0 robot projections. Installed-binary output
parity remains part of the R0 release gate; this review establishes deterministic
analysis behavior and representative scale before those projections are wired.
