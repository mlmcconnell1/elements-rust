# Compatibility fixture matrix

Historical evidence status: the robot-command cases below capture the former Go
and Rust cutover surface. Rust retired those callable aliases on 2026-07-29;
the fixtures remain useful provenance but do not define the current CLI.

This matrix defines the evidence used to compare the existing Go implementation
with the Rust architecture engine. The Go repository is the source of the initial
fixtures and observable behavior; captured results become versioned compatibility
artifacts rather than an obligation to reproduce Go internals.

The [split-product compatibility ledger](compatibility-ledger.md) maps this
evidence back to every command, session method, and artifact family. A ledger
row marked partial, gap, or deferred is not made complete by this matrix.

## Capture rules

Each case records the exact command, working directory, environment relevant to
the result, exit status, stdout bytes, and stderr bytes. JSON and JSONL are also
stored in a normalized form that removes only fields explicitly classified as
nondeterministic. Raw output remains available so normalization cannot conceal a
contract regression.

Compatibility comparisons distinguish:

- **Exact:** byte-for-byte output, including stable ordering.
- **Semantic:** parsed records and values agree; documented formatting or field
  ordering may differ. Field-aware projections are allowed only for named cases
  and fields recorded below; they do not change the captured artifacts.
- **Diagnostic:** exit status and structured error category agree; prose may be
  intentionally improved.
- **Intentional:** a decision-logged product-boundary or diagnostic-presentation
  difference. Capture structure, normalization, and exit status still agree;
  only the documented normalized bytes are exempt.
- **Invariant:** properties such as containment, reachability, or determinism are
  asserted where a single golden output would be too brittle.

All paths in committed expected output are repository-relative or replaced with
`<REPO>`. Timestamps, durations, temporary paths, and tool build identifiers must
be explicitly normalized and listed beside the capture. stdout is reserved for
machine output; diagnostics belong on stderr.

## Existing representative inputs

| Class | Go repository input | Purpose and required observations |
|---|---|---|
| Minimal valid | `testdata/ccsm_minimal.jsonl` | CCSM detection, schema validation, IDs, file/package records, a direct import, summary/node/graph output, and round-trip stability. |
| Declarations | `testdata/ccsm_declarations.jsonl` | File → declaration → member containment and symbol/declaration lookup. |
| Small acyclic Go | `testdata/fixtures/acyclic` | Deterministic Go extraction, package/file hierarchy, imports, topological behavior, no cycles, and scaffold → load → robot-summary flow. |
| Cyclic Go | `testdata/fixtures/cyclic` | SCC membership, cycle listing, deterministic cycle ordering, and graph neighborhood responses. |
| Go executable | `testdata/fixtures/withmain` | `main` presence, package/module facts, entrypoint representation, and hierarchy. |
| Unresolved Go | `testdata/fixtures/unresolved` | Conservative unresolved-import handling, warnings, confidence, and successful partial output. |
| Test/generated mix | `testdata/fixtures/mixed` | `is_test`, `is_generated`, LOC, production/test scope filters, and generated-file exclusion. |
| Python package | `testdata/fixtures/python_basic` | Modules, classes/functions, imports, tests, and deterministic Python scaffold records. |
| Python layouts | `testdata/python-entrypoints/{src-layout,root-layout}` plus extractor-owned synthetic fixtures | `src` and root layouts, PEP 621 scripts, GUI scripts, named entry-point groups, HHP-Lab's `hhplab = hhplab.cli.main:app` shape, malformed and missing targets, multiple scripts, unsupported/empty/unresolved/populated capability states, imports, warnings, and path identity. Packaging declarations are parsed statically; project code is never imported or executed. |
| Rust hierarchy | `testdata/fixtures/rust_hierarchy` plus `expected_hierarchy.json` | Workspace crates and targets, module containment, aliases, gated modules, collision cases, build/example/bench/test/fuzz targets. |
| Rust variants | `rust_standalone` and `rust_workspace` under `testdata/fixtures` | Standalone and workspace discovery, exclusions, nonstandard paths, broken/generated/test sources, and stable hierarchy. |
| Directory source tree | scaffold unit/corpus fixtures plus `elements-session-server` temporary-workspace integration | Deterministic directory identity and ordering; codebase → directory → package → directory/file primary containment; node/search/graph/session round trips; package rollups across directory ancestors; and bounded wide/deep hierarchy continuation. |
| Self-host medium/large | `testdata/selfhost/elements.scaffold.jsonl`, `elements.annotations.jsonl`, and `elements.merged.jsonl` | Realistic scale, overlays, reverse dependencies, search/filter/rollup/hotspot/layer output, enrichment, merge, and deterministic repeated runs. |

Rust fixture source is deliberately extracted with the same parser as production
source. A malformed fixture therefore keeps its `rust_parse_recovery` warning,
reduced file confidence, and fixture tag; scaffold does not suppress the evidence.
Coverage limitations distinguish fixture and production parse gaps. Coverage
remains `partial` even without warnings because extraction promotes only selected
declarations and syntactic relationships. Module ownership warnings are separate
scaffold diagnostics; they do not change file parse confidence or make coverage
complete. Target identity is part of the Rust module locator, so a source shared
by distinct Cargo targets does not itself cause an ownership collision.

In `elements-viewer`, `testdata/fixtures/rust_standalone/src/broken.rs` contains
`pub fn malformed( {`, which fails `syn::parse_file` and produces
`rust_parse_recovery` with confidence 0.5. The hierarchy fixture declares
`mod collision;` while containing both `collision.rs` and `collision/mod.rs`,
which claim `crate::collision` in the same target. Both warnings are intentional
fixture evidence and remain visible. Equivalent production errors still warn.
The viewer tests `TestRustVisibilityRecoveryAndMetadata`,
`TestDiscoverStandaloneTargetsAndModules`, `TestDiscoverAuthoritativeModuleHierarchy`,
and `TestCCSMEmitsTargetQualifiedRustModules` document those fixture expectations
in `pkg/plugins/rustextract` and `pkg/scaffold`.

Reproduce the diagnostics with `elr scaffold --repo ../elements-viewer`.
The Rust scaffold tests `rust_fixture_and_production_parse_warnings_are_distinguished`,
`rust_module_collisions_warn_in_fixture_and_production_paths`, and
`rust_shared_source_targets_do_not_report_duplicate_module_ownership` cover
fixture/production parse gaps, genuine collisions, and valid shared targets.

Verification on 2026-09-10 with version 0.2.2 refreshed the sibling viewer and
reported exactly those two Rust warnings (the 17 Go delimiter false positives
were gone). `reconcile --working-intent` with project `project:elements-viewer`
and observation source `repository_current` matched all 279 working-intent
elements, with zero structural findings. Observation coverage remained `partial`;
the lexical limitation identified fixture parse gaps and no production parse gap.

The self-host fixture is the committed medium fixture. A large-repository case is
captured from the live `elements-viewer` checkout at a pinned Git commit; its manifest
records the commit and input hashes. Large outputs need not be committed in full
when size is prohibitive, but checksums, counts, timings, invariants, and a durable
artifact location are required.

## Additional synthetic inputs to add

These cases fill gaps not represented by the committed fixture pack:

| Fixture | Minimum contents | Expected contract |
|---|---|---|
| `malformed-jsonl` | Invalid JSON, blank line, truncated record, valid record after an error | Stable error category and line number; no panic; documented fail/continue policy; stdout remains parseable. |
| `invalid-schema` | Unknown schema major, missing required ID/kind/path, invalid edge kind/source, duplicate identity | Validation diagnostics identify record and field; unsupported major is rejected; no silent coercion. |
| `ambiguous-identity` | Two records sharing a display path plus aliases | Canonical ID succeeds; ambiguous path produces a structured ambiguity error and candidates. |
| `overlay-conflict` | Scaffold, multiple annotations, stale target, conflicting provenance | Deterministic precedence, confidence/provenance retention, applicability and freshness results. |
| `intent-policy` | Observed edge allowed by one rule and forbidden by another, missing intended edge, undeclared observed edge | Reconciliation categories and violation IDs are stable and explainable. |
| `impact-diff` | Git fixture with working-tree, staged, and ref-pair changes | Changed paths map to canonical nodes; blast radius and revision inputs are explicit and deterministic. |
| `unicode-paths` | Unicode, spaces, and platform-safe punctuation in paths and symbols | Framing/JSON/path identity round trips without corruption. |
| `empty-repository` | No supported source files and no artifacts | Successful empty summary where appropriate; commands needing a node return a typed not-found result. |

## Output and diagnostic capture matrix

The following baseline is captured from Go before equivalent Rust behavior is
accepted. Arguments are exercised both before and after the input path where the
Go CLI currently supports both forms.

| Surface | Fixtures | Evidence |
|---|---|---|
| Format detection and loading | minimal, declarations, malformed, invalid schema, self-host | Parsed canonical model or structured diagnostic; exit status; stdout/stderr separation. |
| `--robot-summary` | minimal, acyclic, mixed, self-host, empty | Exact normalized JSON, scope/kind filters, compact/default shape, freshness state, repeated-run checksum. |
| `--robot-node` | minimal, declarations, ambiguous identity, self-host | Canonical ID and repo-path lookup, direct/reverse dependencies, provenance; not-found and ambiguous diagnostics. |
| `--robot-search` | mixed, declarations, self-host | Stable ranking/tie-breaking, kind/scope/limit behavior, enriched searchable fields. |
| `--robot-graph` | acyclic, cyclic, self-host | Node/edge sets and ordering, filters, truncation metadata, provenance. |
| `--robot-cycles` and shortest path | acyclic, cyclic, self-host | Empty/non-empty SCCs, deterministic members, paths, unreachable result. |
| `--robot-hotspots`, `--robot-layers`, `--robot-violations`, `--robot-rollup` | mixed, intent-policy, self-host | Ranked results with reasons, policy status, production filtering, compact output. |
| `--robot-impact` and `--robot-diff` | impact-diff | Working tree/staged/ref-pair semantics, affected nodes, additions/removals/changes, git diagnostics. |
| Scaffold | every language fixture, mixed-language aggregate, live pinned repo | Exact normalized JSONL, registry IDs, warnings/confidence, deterministic record order, second-run checksum. |
| Overlay/merge | self-host, overlay-conflict | Merge precedence, deterministic facts unchanged, annotation provenance, stale/applicability behavior. |
| Enrichment | minimal writable copy, self-host, overlay-conflict | First-class top-level/family/per-command help and accepted switches; pending/request/upsert/import/audit/progress contracts; batch partial failure; stdout/stderr discipline. |
| Session protocol and projection-v2 cutover | minimal, cyclic, self-host, malformed, high-fan-in, reconciliation | Handshake/capabilities, `projection_contracts` gate, v2 structural/workflow envelopes, grouped dependency references/evidence, concise reconciliation rows/context, revision on responses, typed errors, cancellation, pagination, progress/model-change events, clean shutdown and crash behavior. |
| Directory consumers | generated temporary Rust workspace and live self-host scaffold | Exact directory kind/path/empty-language/primary-parent fields across summary, node, search, graph, hierarchy, layers, rollup, impact, Rosetta anchors, source lens, and framed protocol responses. Directory-only nodes contribute to total node counts but are not fabricated as packages, architectural file nodes, dependency endpoints, or non-source lens memberships. |

Import relationship presentation is based on resolved endpoint element kinds, not
canonical ID spelling. An import whose source and target are both files is reported
as `direct_import`; imports involving a package endpoint are reported as
`package_reference`. Consequently, older projections that misclassified current
`el:file-*` IDs as package references change to `direct_import` consistently in
node, graph, and cycle output.

Python `from package.module import name` scaffolds two different relationship
planes. `runtime_import` records the module file Python executes, while
`symbol_import` records the selected name's defining module (or a resolvable
`package.name` submodule). When the source is `__init__.py`, that structural edge
is `re_export` instead. The selected spelling is retained as the dependency's
`imported_name` extension. Package-facade self-loads are omitted, so cycle reports
do not turn `from . import sibling` into an artificial self-cycle; cycles through
distinct runtime module files remain genuine.

The 2026-08-01 HHP-Lab re-evaluation used a fresh Python-only scaffold and
reported five file SCCs with the new relationship kinds. The CLI SCC
(`cli/__init__.py` -> `cli/main.py` -> `cli/commands.py` -> the `cli` facade) is
a genuine package-initialization cycle. The recipe-executor SCC is different:
`recipe/probes.py` imports the executor inside a function, so it is a real lazy
dependency but not a module-initialization cycle. It is no longer confused with
the executor facade's 51 explicit `__all__` re-exports. This also records the
remaining coverage boundary: cycle analysis does not yet distinguish module-scope
and function-local runtime imports.

For every command family, capture `--help`, missing arguments, invalid enum/filter,
missing file, unreadable repository, and unsupported output format. TOON support is
captured separately from the documented fallback-to-JSON diagnostic.

## Maintenance

Every compatibility artifact carries an input hash, Go commit, Go binary version,
capture command, normalization version, and expected comparison tier. A change to
schema, protocol, CLI, extraction, or semantic behavior must update the relevant
matrix row and expected artifact in the same review. Differences are classified
as required parity, intentional deviation, nondeterminism defect, or existing Go
defect; undocumented drift fails CI.

## Intentional deviation decisions

| Case | Decision | Preserved contract |
|---|---|---|
| `robot-help` | Rust advertises only callable headless/session engine commands; Go also lists enrichment and viewer-owned surfaces. | Versioned stdout manifest, success, stable command/schema discovery. |
| `failure-missing-input` | Rust includes the resolved path and typed dataset-discovery wording. | Failure, empty stdout, `not_found` meaning. |
| `failure-node-not-found` | Rust uses typed lookup wording instead of the legacy Go query shape. | Failure, empty stdout, `not_found` meaning and queried identity. |
| `failure-malformed-jsonl` | Rust uses typed JSONL location/validation wording rather than Go decoder prose. | Failure, empty stdout, `invalid_input` meaning and source location. |

Successful semantic robot outputs receive no exemption. New intentional cases
require both a decision row here and an explicit case-tier change; the comparator
never infers an exemption from a mismatch.

## Tier 2 field-aware projections

These profiles preserve semantic comparison for approved additive or
capture-context differences. Exact cases never use them, and semantic cases not
listed here still require identical normalized hashes.

| Cases | Projected fields | Preserved comparison |
|---|---|---|
| `minimal-cycles`, `selfhost-cycles` | Top-level `truncated`; per-entry `granularity`, `interpretation`, and `relation_kinds` | Cycle counts, members, entries, ordering, and all legacy fields. |
| `minimal-layers`, `selfhost-layers` | `truncated` | Coverage, labels, unlabeled nodes, totals, scope, and ordering. |
| `minimal-rollup`, `selfhost-rollup` | Additive projection totals and subsystem explanation fields | Hierarchy, entrypoints, bridges, inspection order, and legacy subsystem fields. |
| `selfhost-rollup` | Go bounded sections are projected to the captured limit of five; `total_nodes` is omitted because Go counts all structural records while Rust counts filtered architectural nodes. | The first five ordered records in every bounded section and every other legacy field. |
| `minimal-summary`, `selfhost-summary` | `scaffold_status`; Go captures inside its repository and reports the live scaffold fresh, while Rust's explicit cross-repository fixture context reports it stale. Rust also emits additive `weakly_connected_components`; legacy `components` remains its exact compatibility alias. | All repository counts, weak dependency-graph components, hierarchy, languages, kinds, cycles, entrypoints, package facts, and directory fields. Dedicated Rust coverage defines isolates, self-loops, parallel edges, and scoped boundary endpoints. |
