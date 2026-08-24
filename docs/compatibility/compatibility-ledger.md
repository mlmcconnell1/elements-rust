# Split-product compatibility ledger

Status: audit ledger, 2026-07-23.

Superseded on 2026-07-29 for callable Rust surfaces. Robot aliases and
generalized automation rows below are historical cutover evidence; they do not
advertise current commands. Canonical verbs and the generated operation registry
are authoritative. Compatibility-only storage remains available where the
retirement audit could not yet prove safe lineage removal.

This ledger maps every surface in [the Go command inventory](command-inventory.md),
the cross-process session contract, and the persisted artifact families to a
compatibility target and current evidence. It is an index of claims, not a claim
that every row passes. `Gap` and `deferred` rows remain release-gate work.

Tier meanings come from [the compatibility policy](compatibility-policy.md):
Tier 1 is byte compatibility, Tier 2 is semantic compatibility, and Tier 3 is an
approved intentional deviation. A proposed Tier 3 decision is not approved merely
because it appears here.

## Status vocabulary

| Status | Meaning |
|---|---|
| Proven | The cited shipped-binary or cross-language evidence covers the row at its target tier. |
| Partial | An implementation and relevant tests exist, but the fixture manifest does not assign complete differential evidence. |
| Gap | The target is known, but required implementation, differential evidence, or both are absent. |
| Deferred | The Go surface remains available as a legacy reference while a documented removal or replacement decision is pending. |

## Product and top-level surfaces

| Surface | Target | Authoritative replacement / ownership | Evidence | Status and migration impact |
|---|---:|---|---|---|
| Go TUI `[dataset]`, `--graph`, `--focus` | Tier 3 product split | Go viewer owns interaction and rendering; `elements-rust session` owns all repository-derived projections. | `elements-viewer/docs/rust-authoritative-cutover.md`; `elements-viewer/pkg/ui/core.go`; `elements-viewer/tests/review_test.go` | Proven for the ownership split. This is not output parity: users retain the human workflow while semantic reads move to Rust. |
| `scaffold` | Tier 2 generally; Tier 1 for pinned normalized JSONL | `elements-rust scaffold` and `elements-app::scaffold` | `crates/elements-app/tests/scaffold_corpus.rs`; scaffold unit tests; R1 review | Partial. Determinism and corpus evidence exist, but `testdata/compat/go-baseline/manifest.json` has no scaffold cases or per-language tier records. |
| `merge` | Tier 1 for pinned presentation JSONL; Tier 2 for diagnostics/discovery | `elements-rust merge` and `elements-app::merge` | `crates/elements-cli/src/main.rs` merge golden test; `testdata/merge/expected.jsonl`; R1 review | Partial. The pinned bytes are covered, but the compatibility manifest does not record merge success/failure/discovery cases. |
| `enrich` family | Tier 2 unless a row below says proposed Tier 3 | Rust enrichment application services and CLI | `crates/elements-app/tests/enrichment_parity.rs`; `testdata/enrichment-parity`; R1 review | Partial; see the command ledger below. |
| `--version` | Tier 2 | `elements-rust --version` reports the engine identity/version; paired packages carry viewer/engine versions separately. | Clap binary surface; `release/compatibility.json` in elements-viewer | Gap. No captured help/version case proves streams, exit status, and paired-version migration behavior. |
| `--help`, `-h`, topic help | Tier 2 for callable Rust commands; proposed Tier 3 for Go-only topics | Rust human help plus `elements-rust --robot-help` machine discovery | `crates/elements-cli/tests/output_stability.rs` covers the robot manifest only | Gap. Human help, missing topics, and exit/stream behavior are not in the fixture manifest. Go-only topic removal needs an approved Tier 3 decision. |
| global `--scaffold-check=warn|refresh|off` | Tier 2 | Rust robot loading/freshness path | `crates/elements-cli/src/main.rs` parser and unit tests | Partial. Parser behavior exists; no Go differential cases prove discovery, writes, warnings, and refresh side effects. |
| input/artifact discovery precedence | Tier 2 | `elements-app::DatasetContext` and Rust repository/artifact discovery | robot-read and impact integration tests; three captured failure cases | Partial. Explicit missing/malformed cases are captured; implicit discovery, adjacent annotations, subdirectory use, and no-write robot behavior are not fully manifested. |
| stdout/stderr/exit categories | Tier 2, except pinned Tier 1 machine artifacts | Rust CLI/session error and output layers | `crates/elements-cli/tests/output_stability.rs`; captured diagnostic deviations | Partial. The fixture matrix requires every family’s help, invalid argument, missing file, unreadable repo, and unsupported format cases; most remain uncaptured. |
| TOON and `TOON_KEY_FOLDING`/`TOON_INDENT` | Tier 2 | Rust `tru` adapter and JSON fallback | `toon_uses_tru_and_falls_back_to_json_when_it_is_unavailable` | Partial. Fallback is tested, but environment shaping and Go differential bytes are not captured. |
| `ARCHV_RUST_PROFILE` | proposed Tier 3 retirement | No Rust replacement: this Go variable profiles the legacy in-process Rust extractor, not the authoritative Rust engine. | Go inventory only | Deferred, not approved as Tier 3. Removing it affects only legacy extractor diagnostics; paired-engine profiling needs its own documented mechanism if required. |

## Robot command ledger

All successful semantic outputs target Tier 2 unless a pinned artifact explicitly
raises them to Tier 1. The `Evidence` column names fixture-manifest case IDs when
the differential baseline actually assigns a tier.

| Go surface | Rust replacement | Evidence | Status |
|---|---|---|---|
| `--robot-help` | `elements-rust --robot-help` | `robot-help`, approved intentional decision in `fixture-matrix.md`; output-stability manifest test | Proven Tier 3: Rust advertises callable engine surfaces, not Go viewer/enrichment inventory. |
| `--robot-summary` | same flag | `minimal-summary`, `selfhost-summary`; robot-read tests | Proven Tier 2 for captured cases. The explicit fixture's capture-context-dependent freshness status uses the documented field-aware projection. `components` is retained as a compatibility alias for the additive, authoritative `weakly_connected_components` field; both count the selected induced dependency graph, not architectural components. Additive `packaging_entrypoints_status`, `packaging_entrypoints`, and diagnostics distinguish unsupported, supported-empty, unresolved, and populated static Python packaging analysis without changing the legacy inferred `entrypoints` field. |
| `--robot-node` | same flag | `minimal-node`, `selfhost-node`, `failure-node-not-found` | Proven Tier 2 successes; approved Tier 3 diagnostic prose deviation for not-found. |
| `--robot-graph` | same flag | `minimal-graph`, `selfhost-graph`; robot-graph tests | Proven Tier 2 for captured cases. |
| `--robot-cycles` | same flag | `minimal-cycles`, `selfhost-cycles`; output-stability tests | Proven Tier 2 with a field-aware comparison for additive relation/granularity qualification and the explicit `truncated` boolean. |
| `--robot-hotspots` | same flag | `minimal-hotspots`, `selfhost-hotspots` | Proven Tier 2 for captured cases. |
| `--robot-layers` | same flag | `minimal-layers`, `selfhost-layers` | Proven Tier 2 with a field-aware comparison for Rust's additive `truncated` field. Decision recorded 2026-07-19 during the elements rename cutover. |
| `--robot-violations` | same flag, backed by Rust intent/policy | output-stability typed-result test; intent-policy goldens | Partial Tier 2. No Go differential case is in the compatibility manifest; the old Go layer-policy interpretation is replaced by documented Rust architecture intent. |
| `--robot-search` | same flag | `minimal-search`, `selfhost-search`; robot-read tests | Proven Tier 2 for captured cases. |
| `--robot-topo-sort` | same flag | output-stability repeatability and typed-result tests | Partial Tier 2. No fixture-manifest case or Go normalized comparison. |
| `--robot-shortest-path` | same flag | output-stability repeatability and reachable-result tests | Partial Tier 2. No captured reachable/unreachable differential case. |
| `--robot-diff` | same flag | Rust dispatch/application implementation | Gap at Tier 2. No case in output-stability or the compatibility manifest proves old/new behavior or diagnostics. |
| `--robot-progress` | same flag, Rust enrichment view service | output-stability repeatability; enrichment parity tests | Partial Tier 2. No fixture-manifest differential case. |
| `--robot-rollup` | same flag | `minimal-rollup`, `selfhost-rollup` | Proven Tier 2 with documented projections for additive Rust explanations, per-section limiting, and the filtered architectural-node total. |
| `--robot-impact` | same flag, Rust Git impact service | `crates/elements-cli/tests/robot_impact.rs` | Partial Tier 2. Working-tree/staged/ref-pair tests exist, but no fixture-manifest case assigns comparison evidence. |
| shared `--scope`, `--kinds`, `--limit`, `--compact` | same flags | captured minimal/self-host commands plus robot integration tests | Partial Tier 2. Coverage is command-specific; it must not be inferred for uncaptured command/filter combinations. |
| `--format=json|toon` | same flag | TOON fallback test | Partial Tier 2. Unsupported format and all-command encoding cases required by the fixture matrix are missing. |

## Enrichment command ledger

The Rust `enrich` family is a first-class CLI surface with canonical top-level,
family, and per-command help generated from its parser. The R1 review still
establishes Tier 2 as the target for cross-implementation enrichment semantics;
first-class Rust status does not make an unimplemented Go command compatible.
Commands marked “proposed Tier 3” require maintainer approval before they
satisfy the compatibility policy.

| Go command | Rust replacement | Evidence | Status and migration decision |
|---|---|---|---|
| `enrich list` | Candidate: `enrich pending`/`enrich progress`; no exact route | Selection services exist | Deferred, proposed Tier 3 consolidation. Scripts using complete/all listing must migrate only after an equivalent documented query exists. |
| `enrich pending` | same command | enrichment parity fixture, CLI dispatch, and shipped-binary help/switch coverage | First-class Rust command; partial Tier 2 because no Go differential case is assigned in the compatibility manifest. |
| `enrich request` | same command | enrichment parity fixture, CLI dispatch, and shipped-binary help/switch coverage | First-class Rust command; partial Tier 2 because format/source/filter combinations are not fully captured against Go. |
| `enrich handoff` | Candidate: `enrich request`; no alias | Shared request semantics | Deferred, proposed Tier 3 alias retirement. Existing automation must replace `handoff` with `request`; approval and a tested diagnostic are missing. |
| `enrich next` | No Rust CLI route | Priority selection library exists | Deferred, proposed Tier 3 removal or redesign. Centrality/package/cluster/hotspot strategy users have no command-compatible migration yet. |
| `enrich dashboard` | Candidate: `enrich progress`; no equivalent flags | progress/view services | Deferred, proposed Tier 3 consolidation. Layer/depth/sort consumers need a replacement contract before removal. |
| `enrich lint` | No Rust CLI route | validation/audit services exist | Gap at Tier 2 unless explicitly deprecated. Strict nonzero-exit automation has no documented replacement. |
| `enrich audit` | same command | enrichment parity/audit services, CLI dispatch, and shipped-binary help coverage | First-class Rust command; partial Tier 2 because discovery and multi-pair behavior are not captured against Go. |
| `enrich show` | No Rust CLI route | Node/enrichment view services exist | Gap at Tier 2 unless explicitly replaced by a documented robot-node/provenance workflow. Tag-source output has no replacement evidence. |
| `enrich import` | same command | enrichment parity mutation tests, CLI dispatch, and shipped-binary help/switch coverage | First-class Rust command; partial Tier 2. Several Go flags (`--diff`, `--stamp`, `--format`) lack Rust surface/evidence. |
| `enrich upsert` | same command | enrichment parity mutation tests, CLI dispatch, and shipped-binary help/switch coverage | First-class Rust command; partial Tier 2. Entry/risk scores, timestamps, repeatable flag spelling, stamping, and output summaries are not fully surface-compatible. |
| `enrich stub` | No Rust route | None | Deferred, proposed Tier 3 retirement. It emitted heuristic hints and is not authoritative semantic evidence; users must generate explicit annotations instead. |
| `enrich delete` | No Rust route | None | Gap. Mutation parity or an approved retirement with a safe annotation-removal workflow is required. |
| `enrich rollup-packages` | No Rust route | Rust read-time inheritance/rollup services | Deferred, proposed Tier 3 retirement. Materialized package annotations should migrate to read-time authoritative rollups, with a documented data migration. |
| Rust-only `enrich progress` | Rust authoritative addition | R1 review; application, CLI, and shipped-binary help tests | First-class Tier 2 Rust contract. This is additive and does not by itself replace every Go dashboard/list behavior. |
| Rust-only `enrich reconciliation`, `freshness` | Rust authoritative additions | intent-policy goldens, freshness tests, R1 review, and shipped-binary help tests | First-class Tier 2 Rust contracts. These implement post-Go product semantics and are not Go byte-parity targets. |
| Former Rust-only `enrich policy` | No callable route | rejection test and primary help inventory | Retired; it is neither parsed nor advertised as a generalized policy evaluator. |

## Session protocol ledger

The language-neutral contract is `elements-viewer/protocol/viewer-session-v1.json`.
All methods, events, framing, negotiation, revision checks, cancellation, and
typed errors target Tier 2 semantic compatibility between Rust server and Go
bindings. Golden frames may be compared byte-for-byte only where a test names
them as Tier 1; the protocol as a whole is not Tier 1.

| Family | Rust authority | Go consumer | Evidence | Status |
|---|---|---|---|---|
| framing, `initialize`, negotiation | session server/protocol crates | `pkg/sessionprotocol`, `pkg/sessionclient` | shared JSONL fixture, Go protocol tests, raw integration matrix, Rust server tests | Proven Tier 2 for 1.0, including incompatible major and malformed frame, and for the additive 1.1 capability negotiation exercised by the three Specification 5.0 endpoint families below. |
| `session/open`, `shutdown`, `exit` | session server | process/client supervisor | Rust session command tests; Go process/integration tests | Proven Tier 2 for normal lifecycle and reviewed crash/shutdown paths. |
| `view/hierarchy` | Rust hierarchy projection | typed client and `CoreModel` | Rust pagination/revision tests; directory-aware wide/deep/source-filter tests; generated-workspace session test; Go progressive hierarchy and cross-process tests | Proven Tier 2 for the negotiated progressive capability, including primary directory/package/file source containment. Legacy directory-free datasets retain package/target/module presentation. |
| `view/node`, `view/graph` | Rust projection services | typed client and `CoreModel` | shared fixture, Rust tests, Go integration/UI tests | Proven Tier 2. |
| `view/search`, `view/filters` | Rust projection services | typed client and `CoreModel` | Rust paging tests; Go search/filter UI and process tests | Proven Tier 2. |
| `analysis/impact`, `analysis/policyViolations`, `analysis/reconcile` | Rust application services | typed client and `CoreModel` | Rust service/server tests; Go UI/integration tests | Proven Tier 2 for exercised viewer flows. |
| legacy `view/planHierarchy`, `view/planNode` | Rust planned-intent and reconciliation services | typed client and planned-tree presentation | Rust plan/session tests; Go protocol and projection tests | Partial Tier 2 for protocol 1.0. The legacy mapping projection remains explicitly callable but is not advertised by an active capability flag and must not be reinterpreted as Specification 5.0 singular realization. |
| legacy `view/planHierarchy`, `view/planNode` v5 projection | Rust current-plan and singular-reconciliation projections | typed client and paired planned/observed presentation | Rust retained-revision, reconciliation, robot, and session tests; shared 1.1 fixture; Go real-process integration test | Proven Tier 2 recovery surface for protocol 1.1. The methods project the current retained revision, authoritative realization inputs, and `missing`, `realized`, `ambiguous`, or `overlap` primary status; the retired `planned_architecture_v5` flag is not serialized. |
| `element_change_history`, `view/elementChange` | Rust immutable change ledger and resolution service | typed immutable-change viewer projection | Rust schema/ledger/server tests, shared 1.1 fixture, Go validator and cross-process endpoint test | Proven Tier 2 for `elements.change/2.0`: exact observed-state and applicable planned-revision and binding anchors, causal Bead references, SHA-256 content witness, and structured project mismatch/not-found errors. Legacy v1 records remain readable through the one-shot compatibility path but are not misrepresented as v5 anchored history. |
| legacy `analysis/planMigrationAudit` | Rust read-only intent migration analysis | typed migration-audit viewer projection | Rust audit/server tests, shared 1.1 fixture, Go validator and cross-process endpoint test | Proven Tier 2 recovery surface for the bounded read-only audit. The retired `plan_migration_audit` flag is not serialized; all retained legacy plans still receive one of seven closed dispositions when the method is called. |
| `session/refresh` and freshness report | Rust reload/freshness services | typed client, supervisor, and `CoreModel` | Rust refresh/revision tests; Go restart/refresh/event tests | Proven Tier 2 for reviewed flows. |
| projection v2 payload families (`elements.structural-response/2.0`, `elements.workflow/2.0`) | Rust grouped structural projections and concise reconciliation workflow | Go typed dependency/reconciliation bindings and transient lookup/detail rendering | Paired language-neutral manifest, Rust session/CLI tests, Go protocol/client/UI tests, `projection_contracts` capability gate | Deliberate Tier 2 breaking cutover. The former v1 families omitted relationship discriminators or repeated page-constant reconciliation context. Protocol transport remains 1.2, but a 1.2 viewer rejects a server that does not advertise both v2 payload contracts with `operation_registry_invalid`; rollback requires the paired pre-cutover viewer/engine package. |
| `view/graphPath` | Rust session server | typed Go client wrapper; no UI route | Rust server coverage; real-process Go typed-client test | Partial Tier 2. The server currently returns `ViewResult` while the 1.0 specification declares `Page<ViewItem>`; that wire-contract mismatch must be resolved or versioned. |
| `analysis/cycles` | Rust session server | typed Go client wrapper; no active UI route | Rust server tests; Go integration matrix and typed real-process calls | Partial Tier 2. The server `ViewResult` shape does not match the declared `Page<ViewItem>` result. |
| `analysis/hotspots`, `analysis/layers` | Rust session server | typed Go client wrappers; no UI routes | Rust server tests; real-process Go typed-client test | Partial Tier 2. Cross-language invocation is covered, but the server `ViewResult` shapes do not match the declared `Page<ViewItem>` results. |
| `view/provenance` | Rust session server | typed Go client wrapper; no UI route | Rust server tests; real-process Go typed-client test | Partial Tier 2. The page-shaped wire result is cross-language tested; an active viewer flow is not required for the wrapper but remains absent. |
| `$/cancelRequest` | Rust request cancellation | Go context cancellation | Rust cancellation tests; Go client cancellation tests | Proven Tier 2 for request cancellation. |
| progress and invalidation events | Rust server events | Go client/CoreModel event handling | Rust event tests; Go event/revision/UI tests | Proven Tier 2 for initialization, progress, model/freshness, diagnostics, policy/reconciliation, and refresh-complete families. |
| pagination/truncation/page tokens | Rust projections | Go incremental loaders | Rust stale/wrong-token tests; Go hierarchy/search integration tests | Partial Tier 2 across the entire protocol: hierarchy/search/graph are covered, but every page-bearing method is not cross-language tested. |

## Artifact and schema ledger

| Artifact family | Target | Rust authority | Evidence | Status |
|---|---:|---|---|---|
| CCSM scaffold JSONL | Tier 1 for pinned normalized fixture bytes; Tier 2 schema semantics | schema/model/scaffold/registry services | CCSM fixtures, scaffold corpus and determinism tests, directory source-tree producer/consumer tests, live self-host retry, schema tests | Tier 2 directory semantics are proven across producer and current Rust consumers. Tier 1 remains partial because the Go baseline manifest has no scaffold rows; directory emission intentionally changes older pinned bytes. Directory identity is exact-path and coverage remains open-world. |
| persistent ID registry | Tier 2 | Rust registry service | registry unit/move tests and scaffold corpus | Partial: semantic tests exist, but no cross-tool artifact manifest row. Directory identity is exact-locator-only: moves mint IDs and never create aliases or accept fingerprint evidence. |
| annotation sidecar | Tier 2 | Rust overlay/enrichment services | enrichment parity and overlay tests | Partial: mutation/read behavior is tested; forward/backward compatibility cases are not indexed in the baseline manifest. |
| presentation merge JSONL | Tier 1 where pinned | Rust merge service | `testdata/merge/expected.jsonl` exact test | Proven for the pinned minimal golden; broader diagnostics/discovery remain partial. |
| architecture intent/policy | Tier 2; intentional replacement of Go layer-policy meaning | Rust intent/reconciliation/policy services | intent-policy fixture and goldens; R1 decision | Proven as a Rust contract, not Go semantic parity. Migration requires users to adopt versioned architecture intent. |
| freshness/applicability projections | Tier 2 | Rust freshness service | freshness tests and R1 review | Proven as a Rust contract; only compatibility projection fields should be treated as legacy parity. |
| architecture assessments/context/strands | Tier 2 | Narrow Rust architecture-local contracts | Rust authority-boundary conformance suites and system-v4 review | Proven for architecture-local semantics; generic execution and cross-domain reference authority are explicitly rejected. |
| session protocol fixture/schema | Tier 2, with exact golden-message tests where named | Rust server plus language-neutral spec | identical `protocol/viewer-session-v1.*` artifacts in both repositories, Go/Rust conformance tests | Proven for protocol 1.0 and the three independently advertised protocol 1.1 Specification 5.0 capabilities. |
| paired release compatibility metadata | Tier 2 | paired packaging metadata | `elements-viewer/release/compatibility.json`; R2 preview evidence | Proven for the reviewed preview pair only; future release pairs require regenerated evidence. |

## Deferred decisions that block a clean compatibility gate

The following are not approved deviations yet:

1. Consolidate or retire `enrich list`, `handoff`, `next`, `dashboard`, `stub`,
   and `rollup-packages`, with tested migration commands and maintainer approval.
2. Implement or explicitly retire `enrich lint`, `show`, and `delete`; each has
   observable behavior with no complete Rust replacement.
3. Decide the remaining legacy Go help/topic and environment-variable migration;
   the current Rust family and every accepted switch are now parser-derived and tested.
4. Add fixture-manifest rows for every implemented robot command, scaffold,
   merge, enrichment, and session family. Internal determinism tests do not
   substitute for an assigned differential tier.
5. Reconcile the declared `Page<ViewItem>` results with the Rust server's
   `ViewResult` responses for graph path, cycles, hotspots, and layers through a
   compatible implementation fix or a versioned protocol decision.
Until these decisions and evidence are complete, this ledger demonstrates the
scope of the audit but does not by itself satisfy the policy’s “all in-scope
surfaces pass at their assigned tier” release gate.
