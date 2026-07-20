# R1 authoritative semantics review

Date: 2026-07-13  
Gate: `arch-viewer-do4n.7`  
Decision: **PASS**, subject to the repository changes and fixtures reviewed here
remaining green in the final clean-worktree gate.

System-v4 boundary note (2026-07-20): the original generic execution-lineage,
context-provider, and cross-subsystem strand conclusions below were too broad.
They are superseded by architecture-local assessment, bounded context, and
Element-only strand contracts. Functional execution and cross-domain lifecycle
remain with their native providers.

## Decision

Rust is the authoritative writer and semantic engine for scaffold facts,
normalized identity/model construction, overlays and provenance, enrichment,
intent, reconciliation, policy, freshness/applicability, merge presentation,
architecture assessments/context/strands, graph analysis, impact, robot output, and the
typed viewer session. The Go TUI consumes Rust projections and owns only process
supervision, interaction state, navigation, layout, and rendering.

The remaining Go headless implementations are classified as legacy
differential/reference surfaces in the Go repository's
`docs/rust-authoritative-cutover.md`. They are not a fallback for the TUI and
are not the source of product meaning. Their eventual removal-or-maintenance
decision is owned by `arch-viewer-byvt.8` after the paired 1.0 release gate;
file removal remains separately permission-gated.

## Requirement evidence

| R1 semantic gate | Evidence and result |
|---|---|
| Overlay, annotations, provenance, merge | `elements-core::overlay`, `elements-app::merge`, byte-level Go merge golden, orphan/conflict/inheritance tests, atomic output tests. PASS. |
| Enrichment pending/request/upsert/import/audit/progress | Shared `elements-app` selection/request/mutation/view services and CLI routes; `testdata/enrichment-parity` covers incomplete records, aliases, conflicts, imports, progress/dashboard denominator, stale inputs, and mutation diagnostics. PASS. |
| Intent schema and validation | Versioned `elements-schema::intent` records, cross-record validation, applicability references, unsupported/malformed diagnostics, and `testdata/ccsm/intent-policy.jsonl`. PASS. |
| Reconciliation and policy | `elements-core::analysis::reconciliation` is the single evaluator used by application, robot, CLI enrichment, and session services. Stable finding IDs, evidence, applicability, changed-ID reevaluation, and intent-policy goldens pass. PASS. |
| Freshness and applicability | `elements-app::freshness` reports scaffold, intent, annotation, policy, architecture-assessment, and derived-artifact state with typed reason/action codes. CLI/session use the shared report; compatibility coarse fields remain projections. PASS. |
| Architecture assessments and bounded context | Versioned assessment records and typed architecture context validate Element links, deterministic ordering, strict item/UTF-8 byte bounds, and closed serde shapes. Generic execution fields are rejected. PASS (supersedes original R1 lineage scope). |
| Architecture strands | Versioned Element-only evidence references, typed roles/provenance, canonical ordering, catalog validation, and boundary fixtures pass. Execution/context/client and arbitrary-predicate shapes are rejected. PASS (supersedes original R1 shared scope). |
| Robot and session service convergence | Robot summary/node/graph/layers/impact/progress/violations and session projections call Rust application services. Robot violations uses the same architecture-intent policy evaluator rather than a hard-coded or Go policy path. PASS. |
| Go consumer ownership | `cmd/archv` interactive path starts `sessionclient`, then `ui.RunCore`; `pkg/ui/core.go` renders typed hierarchy/node/graph/search/filter/impact/policy/reconciliation/freshness projections. It does not load the legacy graph or recompute semantic results. PASS. |
| Versioning and compatibility | CCSM, intent, architecture assessments/context/strands, and session protocol are independently versioned. Shared Rust/Go protocol goldens, incompatible-major rejection, deterministic fixtures, and structured machine errors pass. PASS. |

## Executed end-to-end workflow

The review fixture was copied to an isolated directory and exercised only with
the shipped Rust binary:

1. Load deterministic scaffold plus sparse/orphan annotations.
2. Produce rich progress and three bounded pending request bundles.
3. Import Go-compatible top-level aliases using a path identity; resolve it to
   canonical ID `a`; accept one record and reject the duplicate deterministically.
4. Load architecture intent and evaluate the observed `a -> b` import.
5. Produce one violated reconciliation finding and one enforceable policy error.
6. Export four presentation records, omitting the orphan while warning on stderr.
7. Query summary, node, graph, and layers from the same scaffold revision.

Observed fixture results:

```text
progress total=3 complete=0 partial=1 missing=2
import created=1 rejected=1 changed_ids=[a]
reconciliation violated=1 findings=1
policy errors=1 violations=1
requests=3 merged_records=4
robot nodes=3 edges=1 scaffold_status=fresh
```

The live Rust self-host was then scaffolded and reloaded. The reviewed run
produced 2,299 production nodes, 309 edges, 2,257 components, and 3 cycles.
Scaffolding took 19.88 seconds at 24,780 KiB maximum RSS; summary took 0.39
seconds at 41,944 KiB, and compact rollup took 0.50 seconds at 41,828 KiB.

Architecture assessments, context, and strands are transport-independent
interfaces rather than repository-mutating commands; their end-to-end workflow
is their conformance suite over a normalized architecture catalog. Those tests
were run alongside the CLI workflow.

## Compatibility decisions

- Presentation JSONL is Tier 1 where pinned: Rust matches the Go minimal golden
  byte-for-byte, including numeric rendering and trailing newlines.
- Enrichment selection, mutation, progress, reconciliation, policy, freshness,
  robot, and session behavior are Tier 2 semantic contracts unless a fixture
  explicitly raises them to Tier 1.
- Rust architecture intent replaces the older Go layer-policy interpretation.
  This is the documented product direction, not an unexplained mismatch.
- Legacy Go headless commands remain for fixture capture during paired-product
  migration. They must not be wired back into the Rust-backed TUI.

## Quality gates

The review requires all of the following from the final shared worktree:

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo build --workspace --all-features
```

Cross-language Go protocol/UI tests and the real Rust-session process test are
additional R2 evidence; they do not replace these authoritative Rust gates.
