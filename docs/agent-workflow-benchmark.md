# Agent workflow benchmark

`tools/agent-workflow-benchmark.py` measures agent completion cost across the
six workflows that response-size measurements alone cannot establish:

1. orientation followed by exact-node inspection;
2. high-fan-in dependent discovery;
3. changed registered-file impact;
4. new unregistered-file analysis;
5. four-assertion proposal and review;
6. refresh followed by reconciliation after implementation.

The harness is separate from `tools/session-benchmark.py`: this benchmark
measures CLI command sequences and semantic handoffs, while the session
benchmark measures sidecar latency, memory, and protocol behavior.

## Run and check

Build the CLI, then run the benchmark from the repository root:

```bash
cargo build -p elements-cli
python3 tools/agent-workflow-benchmark.py \
  --binary target/debug/elements-rust \
  --write-baseline
```

The checked-in baseline is
[`testdata/agent-workflows/baseline.json`](../testdata/agent-workflows/baseline.json).
CI runs the fixture-specific regression guard:

```bash
python3 tools/agent-workflow-benchmark.py \
  --binary target/debug/elements-rust \
  --check
```

The guard keeps each scenario's command count and retry count from growing,
allows bounded fixture-specific response-density growth, and applies a
fixture-specific elapsed-time allowance. These are regression thresholds for
the scenarios, not universal public wire limits.

Mutation scenarios use temporary Git repositories. The measured repository is
read-only; each report records the repository input witness, every command's
output witness, and the binary witness. Approximate tokens use four bytes per
token as a stable comparison heuristic, not a tokenizer claim.

## Baseline summary

The current baseline records the following shape. Exact timings and witnesses
remain in the JSON fixture.

| Scenario | Commands | Input bytes | Output bytes | Approx. output tokens | Semantic result |
| --- | ---: | ---: | ---: | ---: | --- |
| Orientation + exact node | 2 | 138 | 57,711 | 14,428 | bounded; source freshness is stale |
| High-fan-in dependents | 1 | 104 | 33,491 | 8,373 | fan-in 50; 8 returned relation groups |
| Changed registered-file impact | 1 | 149 | 22,186 | 5,547 | 1 changed and 1 resolved file |
| New unregistered-file analysis | 1 | 85 | 1,318 | 330 | 1 unresolved file, explicitly reported |
| Four-assertion proposal/review | 12 | 2,352 | 12,436 | 3,116 | 4 accepted assertions |
| Refresh + reconciliation | 2 | 109 | 2,091 | 523 | current freshness; no continuation |

The benchmark treats explicit stale freshness and unresolved identity as
reported semantic outcomes. They are not silently converted into success or
failure claims.
