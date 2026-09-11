# Viewer session performance evidence

The release-mode session benchmark covers process startup and initialization,
open, hierarchy, node, search, graph, refresh, queued cancellation, resident
memory, and memory growth across repeated requests. It runs three deterministic
workloads: the checked-in minimal CCSM fixture, a freshly scaffolded copy of
this repository, and a generated 5,000-node/10,000-edge graph.

## Diagnose an interactive viewer session

Set `ELEMENTS_SESSION_PROFILE=1` in the environment inherited by the
`elements-rust session` sidecar. The default remains completely quiet. When
enabled, the sidecar writes one `elements.session-performance/1.0` JSON object
per measured request to stderr; framed JSON-RPC stdout is unchanged.

For an HHP-Lab viewer run, launch the viewer from that repository with the
environment variable enabled and capture the sidecar's stderr using the
viewer's normal sidecar-log capture. For a direct protocol harness:

```bash
cd ../HHP-Lab
ELEMENTS_SESSION_PROFILE=1 \
  /home/mlm/Source/elements-rust/target/release/elements-rust session \
  2> /tmp/hhplab-elements-session-profile.jsonl
jq -s 'sort_by(.total_us) | reverse | .[:20]' \
  /tmp/hhplab-elements-session-profile.jsonl
```

The direct command expects framed requests on stdin; it is shown to make the
profiling boundary and capture path explicit. Profiling currently covers
`structural.node`, `view/hierarchy`, `architecture.assertion.list`, and
`architecture.assertion.show`. Records separate:

- `parse_validate`: request decoding and session/revision validation;
- `context` or `authority`: structural context access or composed v6 authority loading;
- `projection`: model query and Rust-owned presentation construction;
- `paging`: architecture filtering and page slicing;
- `response_write`: JSON conversion, framing, and pipe write; and
- `total_us`: the complete measured handler interval.

Native assertion list/show further split `authority` into `authority_load`
(artifact read and strict decode) and `derived_index` (validated evaluator plus
cached projection/index construction). First-build records break the latter
down into `derived_evaluator`, `derived_projection`, and
`derived_lookup_indices`; cache hits report zero for those build-only stages.

Counts report model nodes/dependencies or v6/change records, matched and
returned items, paging/truncation, and bounded node relation counts. They do
not contain source text, assertion prose, paths, or repository contents. A
large `authority` value points toward repeated artifact acquisition; a large
`projection` value points toward Rust query/projection work; a large
`response_write` value can indicate response size or sidecar pipe backpressure.
Native assertion list/show records also expose `authority_cache_hit`,
`derived_index_cache_hit`, `derived_index_builds`, and `projection_cache_hit`.
The build count should be one
for the first repository-backed assertion query in a session revision and zero
for subsequent queries. A projection-cache hit means the query selected from
the validated, sorted projection retained for that revision without rebuilding
the evaluator projection; inline authorities are intentionally counted as
request-local builds. Applicability-specific projections currently remain
request-local. `assertion_id_aliases` and `observed_id_aliases` report
the deterministic stable-identity lookup coverage used by those queries.
Assertion-list records additionally report `projection_candidates`,
`lightweight_matches`, and `wire_items_materialized`; the final count is
bounded by the requested page while the first two describe candidate and
filter work before raw-record attachment and JSON wire conversion.
Assertion-show records report `lookup_candidates`,
`projection_candidates`, and `wire_items_materialized` for indexed identity
resolution and exact-page materialization.

## Reproduce and enforce

Run on an otherwise idle Linux machine from the repository root:

```bash
cargo build --release --workspace --all-features
python3 tools/session-benchmark.py --output /tmp/session-benchmark.json
```

The harness uses only the Python standard library. It speaks the actual framed
stdio protocol to `target/release/elements-session`, samples `VmRSS` from `/proc`,
generates the large corpus without randomness, and exits nonzero when a budget
is exceeded. `--large-nodes` and `--repeat` may reduce exploratory runs;
release evidence uses their defaults of 5,000 nodes and 200 repeated searches.
`--no-enforce` records diagnostic measurements without accepting them.

The native assertion query regression test generates a deterministic roughly
6.5k-record v6 authority in a temporary directory. It retains the fixture's
mixed record families and adds 6.5k observed elements, then profiles a 128-row
list and exact show:

```bash
cargo test -p elements-session-server generated_native_assertion_corpus_reports_proportional_query_work -- --nocapture
```

It asserts cache/index reuse, the full observed-element cardinality, and
candidate-to-wire work counts without any wall-clock threshold. Repeating an
identical observed-relationship shape per generated element is intentionally
avoided because relationships do not add rows to this list/show projection.
With `--nocapture`, the test also emits one
`elements.native-assertion-corpus-profile/1.0` JSON record covering fixture
setup, corpus generation/serialization/write, session requests, authority
bytes, record count, and the nested request profiles.

## Profile self-host scaffold extraction

The closure-time scaffold corpus can emit a separate opt-in profile:

```bash
ELEMENTS_SCAFFOLD_PROFILE=1 \
  cargo test -p elements-app --test scaffold_corpus \
  selfhost_scaffold_is_structural_loadable_and_robot_consumable -- --nocapture
```

The `elements.scaffold-profile/1.0` record reports traversal, Cargo layout,
manifest witnessing, repository-wide Rust test-context analysis, per-language
extraction, record construction, the 20 slowest extracted files, and bounded
file/record/warning counts. Unlike session request profiles, this local
developer diagnostic includes repository-relative paths.

Rust test-context analysis is repository-wide because a source file can inherit
test status through external modules beneath a `cfg(test)` parent. Scaffold
generation computes that set once and passes it to every Rust extraction. A
standalone Rust extractor retains the same conservative fallback. This avoids
walking and parsing the complete repository once per Rust source file without
changing which files are classified as tests.

These budgets are deliberately broad release guards, not microbenchmark
claims:

| Measurement | Budget |
| --- | ---: |
| Startup plus initialization | 500 ms |
| Minimal open | 250 ms |
| Self-host open | 2,000 ms |
| 5k-node open | 4,000 ms |
| Hierarchy or node | 750 ms |
| Search | 1,500 ms |
| Graph | 2,500 ms |
| Refresh | 4,000 ms |
| Queued cancellation response | 250 ms |
| 80-request queue/backpressure burst | 5,000 ms |
| Peak session RSS | 768 MiB |
| RSS growth after 200 identical searches | 48 MiB |

The latency limits leave substantial allowance for slower developer and CI
hosts while still detecting accidental quadratic work or rebuilding the model
per request. The RSS ceiling is below the existing 2 GiB graph-scale release
limit and suitable for a long-lived desktop sidecar. The repeated-request
limit permits allocator high-water behavior while detecting retained response
state. RSS checks are Linux-only by design; do not silently omit them on other
platforms.

## Bounded-response audit

The protocol advertises pagination globally, but bounding differs by method:

| Method | Current bound | Continuation | Audit conclusion |
| --- | --- | --- | --- |
| `view/hierarchy` | Root page defaults to 200, clamps to 1–1,000; each row bounds children | Opaque `hierarchy-v1` token and `truncated` | Fully paginated and bounded. |
| `view/search` | Page defaults to 200, clamps to 1–1,000 | Opaque `search-v1` token and `truncated` | Wire payload is bounded, but all matches are materialized before slicing. Benchmark guards this cost. |
| `view/node` | Each dependency, reverse-dependency, parent, and child list defaults to 200 and clamps to 1–1,000 | No continuation; exact totals and `truncated` expose omitted relations | Bounded detail projection suitable for the viewer. |
| `structural.graph`, `view/graph` | Registry-bounded item pages and serialized byte ceiling; optional root neighborhood depth clamps at 20 | Snapshot/query-bound token, node/edge/containment totals, owned-item counts, boundary IDs, result witness, and `truncated` | Stream order is first node, dependencies, remaining nodes, containments. Endpoint nodes repeat as context; relationships occur exactly once. The complete graph is materialized before slicing. Old numeric graph tokens are rejected. |
| `analysis/cycles` | Defaults to 200 cycle groups; each group caps member arrays at 200 | No continuation; total and `truncated` | Bounded summary projection; oversized SCC membership is explicitly truncated. |
| `analysis/hotspots` | Defaults to 200 ranked entries | None | Bounded top-N projection. |
| `analysis/layers` | Defaults to 200 layers, 200 nodes per layer, and 200 unlabeled examples | No continuation; `total_layers`/`layers_returned`/`layers_truncated`, per-layer `count`/`returned`/`truncated`, and `unlabeled_total`/`unlabeled_returned`/`unlabeled_truncated` disclose every cap. `truncated_sections` names capped nested collections; top-level `truncated` means the authoritative result projection omitted data. | Bounded summary projection. Session-envelope pagination is separate and is reported only by an outer `next_page_token`; this operation does not currently support one. |
| `analysis/reconcile` | Findings default to 200 and clamp to 1–1,000; evidence per finding caps at 200 | Opaque `analysis-v1` token, total, `truncated`, and per-finding `evidence_truncated` | Bounded wire projection; analysis still evaluates the complete model before slicing. |
| `analysis/impact` | Each result category and nested source/cycle-member array caps at 200 | No continuation; `truncated` | Bounded snapshot of the complete impact calculation. |
| `view/filters`, graph path, provenance, refresh | Facets, path nodes, provenance fields, and artifact assessments have explicit server caps | None; complete or explicitly truncated projection | Bounded operation-specific responses. |

Hierarchy, search, graph, and reconciliation are pageable. Other
methods return bounded top-N or complete small projections with explicit
truncation where information may be omitted. The benchmark supplies
`page_size: 200` to interactive list/graph methods and records returned counts
and truncation flags.

## Recorded baseline

Baseline results and environment are generated by the command above. Keep the
JSON capture with release evidence when updating this section; record the
machine, timestamp, Rust version, fixture sizes, exact command, all operation
latencies, peak RSS, repeated-search percentiles, and RSS delta. Timing changes
alone do not justify refreshing a semantic compatibility fixture.

Baseline recorded 2026-07-13 on Linux 6.17 x86-64, four logical CPUs, Rust
1.96.1, using the exact default command above:

| Fixture | Open | Hierarchy | Node | Search | Graph | Refresh | Cancel | 80-request burst | Search p50 / p95 | Peak RSS | RSS growth |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Minimal | 1.9 ms | 0.2 ms | 0.1 ms | 0.1 ms | 0.1 ms | 1.4 ms | 0.07 ms | 1.2 ms | 0.07 / 0.11 ms | 4.5 MiB | 0.0 MiB |
| Self-host, 57 file nodes / 376 file edges | 49.4 ms | 212.1 ms | 10.4 ms | 10.7 ms | 8.9 ms | 57.9 ms | 0.11 ms | 1,025.5 ms | 13.0 / 15.9 ms | 41.2 MiB | 1.7 MiB |
| Synthetic, 5,000 nodes / 10,000 edges | 83.1 ms | 41.8 ms | 48.3 ms | 47.4 ms | 39.4 ms | 100.3 ms | 0.16 ms | 4,131.0 ms | 49.5 / 63.1 ms | 68.2 MiB | 0.08 MiB |

Startup plus initialization p95 was 1.5–1.7 ms in the recorded runs. The
synthetic graph response contained 200 nodes and 279 induced edges with
`page_size: 200`; search likewise returned 200 rows with `truncated: true`.
The cancellation probe returned
`-32800`, the 80-request burst drained completely while responses were held
back until after submission, and a queued search followed by shutdown produced
responses in order and exited cleanly in 55.2 ms.
