# Split-product acceptance milestones

The product consists of an authoritative Rust architecture engine and a Go human
viewer. Rust owns architectural meaning; Go owns interaction and presentation.
These gates are cumulative and require current, reproducible evidence rather than
an implementation-progress estimate.

## Evidence policy

A milestone review links to the exact commits in both repositories, CI runs,
fixture capture manifest, compatibility report, known intentional deviations, and
release artifacts used for the review. Required tests must execute the shipped
binary surfaces, not only internal libraries. Any waived item has an owner, bead,
impact statement, and explicit milestone approval; an undocumented difference is
a failure.

## R0 — Rust artifact consumer and agent CLI

R0 proves that Rust can consume current architecture artifacts and answer the
principal agent questions without changing canonical data.

Acceptance gates:

- The Cargo workspace builds from a clean checkout; formatting, Clippy, unit,
  integration, and dependency-policy checks pass in supported CI environments.
- Rust loads and validates the minimal, declaration, cyclic, mixed, and self-host
  JSONL fixtures, preserving canonical IDs, edge provenance, and deterministic
  ordering.
- Model indexes provide adjacency, reverse adjacency, hierarchy, lookup by
  canonical ID and repo-relative path, with typed ambiguity/not-found errors.
- SCC/cycles, shortest path, fan-in/fan-out, hotspots, layers, and rollups meet the
  fixture matrix's exact, semantic, or invariant compatibility tier.
- The Rust binary implements the agreed R0 robot surface: summary, node, search,
  graph, cycles, shortest path, hotspots, layers/violations, rollup, and impact
  where inputs already contain the needed facts.
- Robot stdout is valid machine output only; diagnostics are on stderr; exit codes
  and structured error categories pass malformed/missing/unsupported-input cases.
- Scope, kinds, limit, and compact filters are bounded and deterministic. Large
  graph/search results report truncation rather than exhausting memory.
- Repeating every R0 command against unchanged input produces the same normalized
  checksum. A differential report against captured Go behavior has no unexplained
  differences.
- The existing Go viewer and Go CLI continue to pass their unchanged quality gates;
  R0 does not require the viewer to use Rust.
- A reviewer can run the Rust orientation workflow against the committed self-host
  artifact and inspect a node, dependency neighborhood, cycle result, and rollup.

R0 is not achieved by library completeness alone: the installed Rust binary and
documented commands must demonstrate the workflow end to end.

## R1 — Rust authoritative producer and semantic engine

R1 makes Rust the sole owner of canonical production and architectural meaning.
The Go viewer may still use its existing loading path during this milestone.

Acceptance gates:

- Rust repository walking, ignores, root detection, and the in-process extractor
  registry scaffold the Go, Python, and Rust fixture families.
- Extractors emit deterministic identities, containment/import edges, package or
  module facts, tests/generated flags, line counts, entrypoints/symbols where
  specified, and conservative warnings/confidence for unresolved or broken input.
- Repeated scaffold runs are byte-stable after documented normalization; cross-run
  and moved-checkout registry tests prove stable identity semantics.
- Rust owns overlay resolution, annotations, provenance, merge/export, enrichment
  pending/request/upsert/import/audit/progress, and freshness/applicability. The Go
  implementation is no longer authoritative for these decisions.
- Architecture intent, observed-versus-intended reconciliation, policy evaluation,
  violations, architecture-local assessments, bounded context, and Element-only
  evidence strands have versioned contracts and conformance coverage.
- Working-tree, staged, and ref-pair impact analysis passes the `impact-diff`
  fixture and explains how changed paths map to architecture nodes.
- All R0 robot operations call the same Rust application services used by producer
  workflows; there is no divergent session/CLI semantic implementation.
- Rust-generated scaffold, annotation, merged, and diagnostic outputs pass the
  fixture matrix. Every Go difference is either resolved or recorded as an
  approved intentional deviation with migration impact.
- The Rust engine successfully scaffolds the pinned live `elements-viewer` repository,
  reloads its own output, applies annotations/intent, evaluates policies, and
  serves agent queries within the agreed resource budget.
- Versioned schema artifacts and compatibility fixtures are published for the Go
  consumer. Unsupported major versions fail clearly; compatible additive fields
  are safely tolerated.
- A reviewer can execute the full source → scaffold → annotations/intent →
  reconciliation/merge → robot-query workflow using Rust only.

R1 cutover documentation names Rust as the canonical writer and semantic engine.
Any remaining Go computation is explicitly classified as display-only.

## R2 — Go viewer over a long-lived typed Rust session

R2 proves the integrated human product. The Go viewer starts and supervises Rust;
Rust initializes the repository once and owns all semantic responses thereafter.

Acceptance gates:

- A versioned, language-neutral protocol defines requests, responses, events,
  capabilities, structured errors, and viewer projections. Generated or validated
  Go and Rust types pass the same golden-message conformance suite.
- Go starts `elements-rust session` as a child process and completes initialization,
  capability/version negotiation, repository loading, and clean shutdown over
  framed stdio. Protocol stdout cannot be polluted by logs or diagnostics.
- Every state-derived response includes a model revision. The viewer discards
  stale responses after refresh/model replacement and visibly represents loading,
  stale, disconnected, and recoverable-error states.
- Typed operations cover hierarchy, node detail, graph neighborhood/path, search,
  filters, cycles/hotspots/layers, impact, policy violations, reconciliation, and
  provenance explanation without the Go viewer recomputing those semantics.
- Long-running requests support cancellation and progress. Search-as-you-type
  cancels superseded work; graph/search payloads support limits and pagination or
  explicit truncation.
- Rust events cover initialization progress, model/freshness changes, diagnostics,
  reconciliation/policy changes, and refresh completion. Event ordering and
  revision behavior pass race-oriented integration tests.
- The Go viewer owns navigation, keyboard workflows, layout, graph rendering,
  interactive search/filter state, and diagnostic presentation only. An ownership
  audit finds no Go ID resolution, overlay precedence, freshness, reconciliation,
  policy, SCC, impact, or canonical-write implementation.
- Missing Rust binary, incompatible protocol, initialization failure, malformed
  frame, core crash, cancellation, and viewer shutdown during work produce tested,
  understandable behavior. There is no silent fallback to divergent Go semantics.
- The integrated viewer passes existing navigation/rendering tests plus
  cross-process tests against minimal, cyclic, malformed, and self-host fixtures.
  The self-host session remains responsive under the agreed startup, interaction,
  memory, and refresh budgets.
- Packaging installs compatible versions of both binaries and verifies discovery
  on every supported platform. A compatibility matrix covers supported adjacent
  versions and rejects incompatible major versions.
- Agent one-shot commands and viewer session requests demonstrably use the same
  Rust services and return equivalent semantic results for the same revision.
- A reviewer can launch the packaged Go viewer in the pinned self-host repository,
  browse hierarchy/details/graph, search, inspect a violation and reconciliation,
  refresh after a source change, recover from a restarted core, and then run the
  equivalent Rust robot query.

R2 is the first integrated split-product milestone. It is complete only when both
repositories are committed and pushed, their release artifacts are paired, all
cross-repository gates pass, and the handoff documents supported behavior and
remaining post-R2 work.
