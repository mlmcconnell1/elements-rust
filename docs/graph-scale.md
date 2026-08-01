# Graph scale harness

`elements-core` includes a deterministic, dependency-free release-mode scale
harness. It covers model and graph construction, strongly connected
weakly connected dependency-graph components, shortest paths, reverse closure, degree metrics, layer grouping,
and architecture rollup.

```bash
cargo run --release -p elements-core --example graph_scale -- 10000 4
```

The arguments are node count and requested fan-out. The generated graph uses a
ring plus deterministic long-range edges, so it is connected and reproducible
without a random seed. Output includes operation timings, structural counts, a
conservative endpoint/ID byte proxy, and a checksum over every computed result.
Run the same command twice to verify equal counts and checksums; timings are
expected to vary.

This is a scale and regression harness, not a statistically rigorous
microbenchmark. Criterion is intentionally omitted until repeated measurements
or per-operation distributions are needed. Use an otherwise idle machine and a
release build when recording results.

## Initial baseline and targets

Record the machine, Rust version, command, complete output, and date when
updating the baseline. The initial engineering targets are deliberately broad:

- 10,000 nodes and about 40,000 edges complete every individual analysis in
  under one second on a contemporary developer workstation.
- 50,000 nodes and about 200,000 edges complete the entire harness without
  exhausting 2 GiB of memory.
- Repeated runs with the same inputs produce identical counts and checksum.
- Runtime and the reported endpoint/ID memory proxy grow approximately
  linearly at fixed fan-out; investigate any repeatable increase above 2.5x
  when node count doubles before optimizing.

The endpoint/ID byte value is not resident-set size: it excludes `BTreeMap`,
`Vec`, record, and allocator overhead. For release decisions, pair it with an
OS measurement such as `/usr/bin/time -v` where available. Keep that external
measurement out of automated assertions because it is platform-dependent.

### Baseline procedure

```bash
rustc --version
cargo run --release -p elements-core --example graph_scale -- 10000 4
cargo run --release -p elements-core --example graph_scale -- 10000 4
/usr/bin/time -v cargo run --release -p elements-core --example graph_scale -- 50000 4
```

Initial baseline recorded 2026-07-12 on Linux x86-64 with Rust 1.96.1:

| Nodes | Edges | Full operation time (sum) | Maximum RSS | Checksum |
| ---: | ---: | ---: | ---: | --- |
| 10,000 | 40,000 | 0.43 s | not recorded | `09d80216a7d4333a` |
| 50,000 | 200,000 | 2.08 s | 676 MiB | `f2f7468bdf18a89a` |

“Full operation time” sums the reported generation, construction, and analysis
timings and excludes compilation. The 50,000-node run initially exposed a stack
overflow in recursive SCC traversal; replacing the call stack with explicit DFS
frames retained the 10,000-node checksum and completed at the figures above.
These numbers are orientation data from one machine, not CI thresholds.

Only optimize a result after reproducing the bottleneck with this harness (or a
more focused profiler). Preserve the checksum when an optimization is intended
to retain behavior.
