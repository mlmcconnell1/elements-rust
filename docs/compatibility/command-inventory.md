# Go `archv` command and configuration inventory

Historical baseline only: this inventory records the pre-simplification Go
surface. As of 2026-07-29, Rust's callable `--robot-*` entry points are retired;
current Elements usage is defined by the canonical verb help and operation
registry. The rows below remain migration evidence, not operating instructions.

Baseline: Go `archv` 0.102. The executable's authoritative machine discovery
surface is `archv --robot-help` (`manifest_version: "1"`); this inventory also
records human/TUI and legacy enrichment commands visible in source/help but not
currently included in that manifest.

Compatibility targets, authoritative replacements, evidence, and unresolved
decisions for every inventoried surface are tracked in the
[split-product compatibility ledger](compatibility-ledger.md).

## Top-level surfaces

| Surface | Arguments and flags | Behavior |
|---|---|---|
| TUI | `[dataset]`, `--graph`, `--focus <id-or-path>` | Loads a scaffold plus adjacent annotation overlay (or a non-scaffold dataset); focuses by canonical ID, path, or declaration locator. Bare invocation opens the default live view. |
| `scaffold` | `--repo <path>` (`.`), `--out <path>` (`<repo>/.elements/elements.scaffold.jsonl`), `--language <lang>`, `--registry <path>` (`<repo>/.elements/elements.registry.jsonl`) | Writes deterministic CCSM JSONL and updates the persistent ID registry. Success emits an `elements.scaffold-receipt/1.0` JSON receipt with counts, witnesses, freshness, registry effects, and Git/non-Git working-source state. Registered extractors are Go, Python, and Rust. |
| `merge` | required `--scaffold`, optional `--annotations` (adjacent sidecar), required `--out` | Exports presentation JSONL; explicitly not canonical. Warning, merge warnings, and count/path go to stderr. |
| `enrich` | commands below; global `--file <annotations.jsonl>` accepted anywhere | Reads/writes the annotation sidecar, normally repo-root `.elements/elements.annotations.jsonl`. |
| metadata/help | `--version`; `--help`/`-h`; `help [scaffold\|merge\|enrich\|robot-topic]` | Version is `archv <version> [revision=<VCS hash>] [dirty]`, sourced from Go build info. Help and version use stdout and succeed. |

Global `--scaffold-check <warn|refresh|off>` (also `=` form) is removed before
dispatch. It applies to the implicit default scaffold: `warn` is the default,
`refresh` regenerates stale facts, and `off` suppresses the check.

## Robot commands

All successful robot results are stdout JSON by default. `--format json|toon`
selects encoding; if `tru` is unavailable TOON warns on stderr and falls back to
JSON. Diagnostics remain stderr. Except `diff`, the following accept an optional
positional dataset path (after/beside the robot flag); omission invokes default
discovery. Robot loading never writes an absent scaffold: it extracts in memory.

| Command | Required/special arguments | Shared shaping |
|---|---|---|
| `--robot-help` | none; emits capability manifest and schemas | `--format` |
| `--robot-summary` | — | shared filters |
| `--robot-node <id-or-path>` | canonical ID, path, or declaration locator | `--limit`, `--compact` |
| `--robot-graph` | — | `--scope`, `--kinds`; `--byte-budget` or `--token-budget` with optional `--continuation-token` |
| `--robot-cycles` | — | —; each cycle entry qualifies its relation kinds, structural granularity, and interpretation so file/module SCCs are not presented as package cycles or policy violations |
| `--robot-hotspots` | —; default top 20 | `--scope`, `--kinds`, `--limit` |
| `--robot-layers` | — | `--scope`, `--kinds`, `--limit` per layer, `--compact` |
| `--robot-violations` | loads policy relative to dataset root | — |
| `--robot-search <query>` | substring over path/name/summary/tags | `--scope`, `--kinds`, `--limit` |
| `--robot-topo-sort` | — | — |
| `--robot-shortest-path <from> <to>` | IDs or paths | unresolved endpoints are a successful structured `reachable:false` result |
| `--robot-diff` | required `--old <path> --new <path>` | no positional dataset |
| `--robot-progress` | optional positional scaffold, `--scaffold`, `--file` | — |
| `--robot-rollup` | — | all shared filters; `--byte-budget` or `--token-budget` with optional `--continuation-token` |
| `--robot-context <query-or-element>` | ranked task-focused context bundle | all shared semantic filters; `--direction dependencies|reverse|both`; `--depth`; `--byte-budget` or `--token-budget` with optional `--continuation-token`; optional `--resolution-byte-budget` for unselected results |
| `--robot-impact` | `--staged`; or `--base-ref` with optional `--head-ref` (HEAD); `--max-depth` | discovers git changes and reverse blast radius |

Robot shared filters are `--scope all|production|tests`, `--kinds
file,package,symbol,module,crate_target` (comma-separated; `all` clears),
non-negative `--limit`, and `--compact`. Supported commands accept both
`--flag value` and `--flag=value`. Production excludes tests, generated nodes,
and `testdata`; test scope retains test files/fixtures.

Every supplied semantic filter is conjunctive: a node must satisfy scope,
kind, path, language, test/generated state, layer, cycle, package, and every tag
constraint that is present. `robot.context` distinguishes a missing focus from
a focus that matched before filtering via the machine-error `match_status`, and
returns the normalized active filters in its diagnostic details.

Graph and rollup budgets are hard serialized-output bounds. Budgeted responses
include complete pre-truncation totals, returned counts, omitted-section names,
and an opaque deterministic continuation token. Canonical graph pages stream
the first node, dependencies, remaining nodes, then containments. Each
relationship occurs once; parallel records retain their multiplicity. Repeated
endpoint nodes carry `page_role: relationship_endpoint` and do not inflate
`returned_nodes` or totals. `page_boundary_node_ids` discloses references outside
the owned node page, including primary parents. `scope_role` independently
distinguishes selected nodes from query-boundary context. Graph `--limit` and
`--compact` bound items per page, with remaining items reachable through
`--continuation-token`; they do not discard endpoint records or relationships.
Canonical graph tokens bind the query, projection, snapshot, and result.
`--token-budget`
uses a conservative four-byte-per-token ceiling.
`robot.context` responses identify schema `robot.context` version `1.2`; their
nodes include direct/inherited annotation provenance. Context continuation
tokens are v3 cursors bound to the scaffold, annotations, normalized query and
filters, traversal parameters, and ranked witnesses. A changed input or query
therefore returns `stale_state` instead of silently resuming the wrong page.
The full JSON Schema is published by `--robot-help` under
`schemas["robot.context"]`.

Version 1.2 also reports the original and normalized query, bounded weighted
anchor candidates (including kind, compact summary, and architectural layer),
confidence decision evidence, and up to three selected anchor IDs. Graph
expansion occurs only for deterministically strong single- or multi-anchor
resolution; ambiguous or weak evidence returns suggestions without graph context.
`--resolution-byte-budget` optionally gives those unselected responses a smaller
hard bound without reducing graph capacity for strong responses.

Normalization, filtering, bounds, provenance, selected-anchor evidence, and
cursor validation are guaranteed contract behavior. Candidate ordering and
confidence are deterministic heuristics and may evolve with the advertised
resolver version. Consumers should branch on `resolution.confidence`. For
`strong`, use every `selected_anchor_ids` entry and the returned combined graph
context. For `ambiguous`,
present the bounded candidates and ask for an exact ID, path, quoted phrase, or
tag. For `weak`, present the evidence as suggestions only and request a more
specific architecture term. A true no-match returns a successful `weak`
resolution with no candidates and explicit follow-up guidance. A `not_found`
error with `match_status` set to `excluded_by_filters` means evidence existed
but failed the conjunctive semantic filters.

### Resolver evaluation gates

`testdata/context/resolver-evaluation.json` pins semantic paths and kinds for
realistic implementation, debugging, cursor, boundary, cross-layer, quoted,
compound, stop-word-heavy, weak, no-evidence, and filter-exclusion prompts. The
corpus requires at least 90% top-three relevance and 100% precision for selected
strong anchors, with zero false-strong outcomes. Every ambiguous result must
offer at least two distinct kind/subsystem signatures. These thresholds favor a
withheld graph over confidently expanding the wrong architecture context.

The same gate caps candidates at three, serialized responses at 30,000 bytes,
aggregate debug-test latency at 15 seconds, and a 256-item node-count memory
proxy (candidates, returned nodes, and boundaries). The time threshold is loose
enough for unoptimized CI binaries while still detecting accidental superlinear
regressions; the structural memory proxy remains deterministic across allocators.

## Enrichment commands

Manifested commands and flags:

- `list`: `--scaffold`, `--status missing|partial|complete`, `--format`.
- `pending`: `--scaffold`, `--status missing|partial`, `--limit`, `--summary`,
  `--jsonl`, `--format`.
- `request` and `handoff`: `--scaffold`, `--pending`, `--status
  missing|partial`, `--format json|jsonl|toon`, `--source
  none|docstring|excerpt|full`, `--excerpt-lines`, `--max-deps`,
  `--max-reverse-deps`, `--token-budget`, `--compact`.
- `next`: `--scaffold`, `--limit`/`--batch`, `--strategy
  centrality|package|cluster|hotspot`, `--with-commands`, `--format`.
- `dashboard`: `--scaffold`, `--by-layer`, `--depth`, `--sort
  name|missing|coverage`, `--format`.
- `lint`: `--scaffold`, `--strict`, `--format`. Strict findings produce a
  non-zero exit.
- `audit`: `--json`, `--format`, `--scaffold` (otherwise discovers all repo
  artifact pairs), and `--file` for a single pair.
- `show <id-or-path>`: `--scaffold`, `--format`, `--show-tag-sources`.
- `import`: stdin is unconditional (`--stdin` is accepted); `--scaffold`,
  `--strict`, `--dry-run`, `--diff`, `--stamp`, `--format`. Apply summary is
  structured stderr; warnings may be plain stderr.
- `upsert`: either `--stdin` (one object) or `--id`; `--scaffold`, `--strict`,
  `--dry-run`, `--stamp`, `--format`; setters `--summary`, `--layer`,
  `--confidence`, `--entry-point-score`, `--risk-score`, `--notes`,
  `--last-analyzed-at`; repeatable `--tag`, `--owner`, `--responsibility`; and
  corresponding `--clear-*` flags. Dry-run record is stdout; apply summary is
  structured stderr.

Shared enrichment selection filters are `--scope
production|files|packages|production-packages|all`, repeatable `--id`,
`--path-prefix`, `--language`, `--kind file|package`, the mutually meaningful
test/generated include/exclude/only flags, and `--include-testdata` /
`--exclude-testdata`. These apply to list/pending/request/handoff/next/dashboard/
lint where advertised by the manifest.

Additional source-dispatched commands not yet advertised by `--robot-help` are
`stub`, `delete <id>`, and `rollup-packages`; they are compatibility surface
until deliberately deprecated. `enrich help <command>` exposes their prose
contracts.

## Input and artifact discovery

- Default names are `.elements/elements.scaffold.jsonl` and
  `.elements/elements.annotations.jsonl` under the detected repository root.
- An explicit dataset path is used literally. A path recognized as a scaffold
  is loaded as a live scaffold+overlay view; other JSONL is loaded directly.
- Default discovery tries the current relative path, then the detected repo
  root. Human/TUI loading auto-generates a missing scaffold only when invoked
  from a repository root. Robot loading instead finds the repo from a
  subdirectory and scaffolds in memory without filesystem writes.
- Annotation operations prefer the sidecar adjacent to their scaffold/file;
  explicit `--file` and `--scaffold` win. Policy lookup is dataset-root-relative.
- Explicit missing/malformed inputs are fatal; they do not silently fall back.

## Streams, errors, environment, and parity notes

`fatal` writes `archv: <message>` to stderr and exits 1. Normal structured
query output is stdout and success is 0. Help/version are stdout/0. Scaffold,
merge, stale/refresh, extraction, and fallback diagnostics use stderr. Unknown
or missing arguments and invalid enum/numeric values are stderr/1. Some domain
negative answers (notably an unresolved shortest path) remain stdout/0, so Rust
must preserve command-specific semantics rather than treating every result
containing `error` as process failure.

Environment inputs currently affecting observable behavior are:

- `TOON_KEY_FOLDING`: passed to TOON encoding.
- `TOON_INDENT`: integer clamped to 0..16; invalid values are ignored.
- `ARCHV_RUST_PROFILE`: enables periodic/detailed Rust-extractor profiling on
  stderr (including every 25th extraction call).

No general config file or `ARCHV_*` path override is present. Build metadata
comes from Go's embedded `vcs.revision` and `vcs.modified`. For Rust parity,
the machine manifest, schema IDs, stable ordering, stdout/stderr separation,
exit codes, discovery precedence, no-write robot guarantee, and version/capability
negotiation are compatibility contracts; the Go TUI itself remains viewer-owned.
