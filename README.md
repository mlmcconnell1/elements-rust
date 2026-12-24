# elements-rust

`elements-rust` is the authoritative engine for native Specification 8 working
intent, deterministic repository structure, structural drift, reconciliation,
and exact Element-change provenance. Native v8 working intent is the active
intent authority; retained v6/v7 artifacts are explicit compatibility-only
inputs for audit and recovery.

## Quickstart

```bash
cargo install --path crates/elements-cli --locked
elements-rust init
elements-rust scaffold --repo .
rg -n "ReconciliationService" crates
elements-rust node crates/elements-core/src/reconciliation_v6.rs
elements-rust impact
```

The agent or Rosetta interprets task prose and uses `rg` or repository-native
search to select an exact ID, path, symbol, or witnessed change. Elements then
answers deterministic structural and impact questions about that anchor.
Canonical verbs discover the repository and its conventional `.elements`
artifacts without a positional scaffold path.

`cargo install --path crates/elements-cli --locked` installs both
`elements-rust` and its short `elr` alias; they run the same CLI and emit the
same results. Successful direct commands emit canonical JSON on stdout by
default. Only structural read commands (`summary`, `node`, `search`, `graph`,
`cycles`, and `layers`) offer `--format json|toon`; JSON remains their default.
Other commands deliberately do not accept redundant `--json` or `--format`
flags. Diagnostics always go to stderr.

`elr type-uses <ID> [--repo PATH] [--limit N]` shows where code accepts,
returns, stores, or constructs an exact Rust, Go, or Python type. Each match
includes its source location. Ambiguous candidates appear separately. The
command discovers the scaffold from the current directory and reports up to
100 sites by default (maximum 1000). See the
[type-use query contract](docs/architecture/type-uses.md).

The default scaffold also includes Astro, TypeScript, JavaScript, CSS,
`package.json`, and `tsconfig.json`. Run `elr scaffold --repo .` at the site
root, then `elr graph src/pages/index.astro` to inspect the home page's
dependencies. No Node installation or site build is needed. See the
[web extraction contract](docs/web-extraction-contract.md) for filters,
route conventions, and resolution limits.

Rosetta is the agent-facing, read-only composition layer across the provider
model:

- Goals owns desired functionality, intent, criteria, evidence, and fulfillment.
- Elements owns reviewed architecture, observed structure, reconciliation,
  structural drift, and immutable change provenance.
- Beads owns realization work, priority, assignment, dependencies, and closure.
- Rosetta reads all three to orient agents without becoming their authority.

Elements never interprets task prose, schedules work, decides Goal fulfillment,
or provides general agent execution or organizational authorization. A Bead may
implement an architectural choice but may not silently make one; newly
discovered architectural choices require an explicit reviewed Elements
decision.

Run `elements-rust init` once before the first scaffold. By default, it uses
the target repository folder name as the project ID. Use
`elements-rust init --project-id <ID>` to choose an exact identity; this is
useful when separate projects share a folder name. Folder names are not
globally unique. Use `--repo PATH` to select a different target folder. Init
atomically creates only the canonical project metadata, an empty legacy
architecture stream for explicit recovery, and the empty Element-change
ledger. An exact retry reports
`already_initialized`; partial, different, malformed, symlinked, or
noncanonical targets are refused without overwrite. An existing project keeps
its persisted identity on plain retries, including after a move or rename.
Callers that intentionally want a newly minted opaque identity can use
`elements-rust init --generate-project-id` and retain the reported
`project_id`.

`elements-rust scaffold --repo .` then refreshes two deterministic views from
the same extractor run: `.elements/elements.scaffold.jsonl` for CCSM structural
reads and the native current-observation projection
`.elements/elements.observations.jsonl`. It also maintains the separate
persistent identity registry. `scaffold --check` checks both projections. Do
not hand-edit any of these generated artifacts.

The source scaffold has a closed `directory` Element kind for relevant physical
directories. Its locator is the exact normalized, slash-separated,
repository-relative directory path; `.` is never a directory Element. An
unchanged locator reuses its registry identity, while a rename or move mints a
new identity. Directory identity does not use registry aliases, basenames,
descendant content, fingerprints, or Git history. The source projection uses
one primary `elements.core/source_contains` tree: ordinary directories contain
child directories/files; a package-root directory contains its distinct
package; and a package contains its package-relative directories/files. A root
package attaches directly to the codebase. Only an included, valid Cargo
manifest with `[package]` creates a package Element; workspace-only, malformed,
excluded, and out-of-scope manifests do not. These source observations remain
partial and do not claim complete filesystem or build coverage.

Directory discovery is one repository-level aggregation over the already
selected extractor results and Cargo package set; language extractors do not
emit directory facts. When Rust is enabled, every walked `Cargo.toml` is
witnessed as a selection/control input. The nearest manifest is an ownership
boundary: an included valid `[package]` owns Rust files, while a workspace-only,
malformed, or excluded boundary never falls through to an outer package.
Generated-only or ignored branches do not mint directory Elements, and
symlinks are never followed.

For a write-free current-source review, `elements_app::current_overlay` builds
an ephemeral overlay against the retained registry. It reports each
observation as `registered_current`, `registered_alias`,
`tentative_fingerprint`, or `unregistered`; only the first two states enter
the derived topology. Tentative and new observations retain their locator and
kind but receive no fabricated canonical ID, and deletions or changed package
manifests make completeness explicitly indeterminate. The overlay does not
write the scaffold, observations, registry, annotations, or retained history.

## Semantic enrichment

`enrich` is a first-class command family for direct semantic evidence about
observed Elements. Annotations are stored separately from generated structure,
normally in `.elements/elements.annotations.jsonl`, and never create or accept
planned architecture. Discover the complete live surface with:

```bash
elements-rust enrich --help
elements-rust enrich request --help
elements-rust enrich upsert --help
```

The family provides `request`, `pending`, and `progress` for selecting and
authoring enrichment; `audit` for repository coverage; `import` and `upsert`
for validated sidecar mutations; and `reconciliation` and `freshness` for
read-only derived views. Selection commands support exact IDs, path prefixes,
language, CCSM kind (including `directory`), scope, coverage status, and bounds
where applicable. `request` additionally controls source capture, dependency
caps, token budget, compact output, and JSON/JSONL framing. Mutation commands
support explicit scaffold/sidecar paths, strict ID validation, and dry-run;
`upsert` exposes field setters and matching clear switches.

Read commands emit JSON on stdout. Applied `import` and `upsert` operations
write their mutation summary to stderr; `upsert --dry-run` emits the prospective
annotation on stdout. Every accepted switch, value domain, and default is
documented by the corresponding `elements-rust enrich <COMMAND> --help` page.

The retained v6 `reconcile` and `explain` commands remain available for
explicit compatibility and historical recovery. They discover retained v6
architecture records and must not be confused with the native v8 workflow
below. Native v8 correspondence and reconciliation use the current working
intent view directly and never import retained v6/v7 intent authority.

## Native Specification 8 workflow

Use the native workflow while intent is being authored or regenerated:

```bash
elements-rust intent derive --input derive.json --repo . --save
elements-rust intent validate
elements-rust intent import --input working-intent-import.json --repo . --dry-run
elements-rust intent upsert --input one-intent-element.json --repo .
elements-rust intent view --repo .
elements-rust correspondence resolve-batch --input resolve.json --repo .
elements-rust reconcile --working-intent --input reconcile.json --repo .
elements-rust intent pin --input pin.json --repo .
elements-rust intent accept --input accept.json --repo .
```

Derivation writes only when `--save` is explicit. Validate reads native
`elements.intent-element/8.0` records from the canonical working-intent file by
default and never writes. Import's canonical request is a versioned
`elements.working-intent.import.request/1.0` envelope; upsert accepts one native
record. Applied mutations serialize and atomically update the canonical
`.elements/elements.working-intent.jsonl`;
`--dry-run` validates the same prospective state without writing. View,
correspondence, and reconciliation are read-only; pinning and acceptance are
separate optional durability and governance boundaries. A populated
`.elements/elements.v6.jsonl`
or `.elements/elements.planned-correspondence.jsonl` cannot change these native
v8 results.

For the explicit retained-v6 compatibility workflow, `reconcile` without
`--working-intent` discovers the project identity, current structural snapshot,
retained `.elements/elements.v6.jsonl`, current regenerable
`.elements/elements.observations.jsonl`, and immutable
`.elements/elements.changes.jsonl`. These roles are composed in memory; observed
facts are never copied into authored architecture. Bare reconciliation is
read-only, never refreshes a missing or stale observation projection, and does
not retain its generated reconciliation revisions. Missing observations report
indeterminate freshness; observations from another snapshot report stale
freshness and cannot support current evidence. `explain` without another
authority option accepts an exact revision already present in the selected
retained v6 records:

```bash
elements-rust reconcile
elements-rust explain <RECONCILIATION_REVISION_ID>
```

To carry an ordinary reconciliation result into a later explanation, explicitly
request a self-contained ephemeral bundle and then select that exact file:

```bash
elements-rust reconcile --explainable >reconcile.json
BUNDLE_PATH=$(jq -r '.bundle.path' reconcile.json)
REVISION_ID=$(jq -r \
  '.items[] | select(.kind == "reconciliation_projection") | .value.record.revision_id' \
  reconcile.json | head -n 1)
elements-rust explain "$REVISION_ID" --from "$BUNDLE_PATH"
```

Automation can choose a new, deterministic destination instead:

```bash
elements-rust reconcile --bundle /tmp/my-reconcile-bundle.json >reconcile.json
REVISION_ID=$(jq -r \
  '.items[] | select(.kind == "reconciliation_projection") | .value.record.revision_id' \
  reconcile.json | head -n 1)
elements-rust explain "$REVISION_ID" --from /tmp/my-reconcile-bundle.json
```

`--explainable` creates one protected, uniquely named file in the platform
temporary directory. `--bundle <PATH>` exclusively creates the named file and
refuses an existing target. These files are integrity-checked, temporary,
non-canonical evidence. They are not automatically discovered by revision ID,
merged with current repository authority, promoted to retained records,
automatically deleted, or suitable as durable Element-change anchors. Keep or
remove them according to the caller's own data-lifecycle policy. Durable
reconciliation retention is a separate capability.

In bundle-backed output, `bundle.source_content_witness` identifies the full
source dataset used by the original reconcile run. The top-level
`source_content_witness` identifies the isolated evidence closure evaluated for
the current explanation page; clients must not treat those two scopes as
interchangeable.

Explicit `--v6-records` and `--change-ledger` paths remain available for
offline inputs. Both commands also retain strict `--input`/`--stdin`
`elements.workflow/2.0` requests as expert overrides. `explain --from` is an
isolated authority selection and therefore cannot be combined with those
retained or strict-request authority options.

Architecture mutations use a retained digest-addressable review flow:

```bash
elements-rust plan --input proposal.json
elements-rust approve <PLAN_DIGEST> --actor user:reviewer \
  --reason "reviewed exact plan" --decided-at 2026-07-30T04:00:00Z
elements-rust apply <PLAN_DIGEST> --actor user:reviewer \
  --applied-at 2026-07-30T04:01:00Z
```

`plan` prints the complete exact plan and retains it in the append-only local
review history. Use `plan --ephemeral` for a write-free preview. The strict
`--input`/`--stdin` decision and application contracts remain supported.

## Canonical storage roles

Elements assigns every retained artifact to exactly one authority role:

- **active intent** — native v8 working elements, immutable v8 pins, and
  optional acceptance records;
- **legacy architecture** — retained v6/v7 records and planned-correspondence
  history, readable only through explicit compatibility or recovery operations;
- **persistent structural identity** — `elements.registry.jsonl`, including
  current locators and rename/move aliases where the kind permits them;
  directory entries deliberately never acquire aliases, and the registry
  cannot be reconstructed from one scaffold snapshot;
- **regenerable observed facts** — `elements.scaffold.jsonl` and the canonical
  typed `elements.observations.jsonl` projection, which only explicit scaffold
  refresh may recreate; and
- **append-only history** — Element changes, reviewed architecture
  plans/decisions/receipts, and migration links.

`elements_app::storage_roles::storage_discovery_metadata()` exposes only
canonical artifacts grouped by these roles.
`elements_app::storage_roles::audit_storage()` is a deterministic, read-only
cutover check over exact artifact bytes, annotation retention, registry rename
continuity, and required consumer evidence.

The earlier `elements.semantic-scaffold.jsonl` name remains compatibility-only.
It is neither refreshed nor discovered by conventional workflows, and has not
been promoted or retired.

Legacy intent, migration source, presentation, and assessment lineages remain
compatibility-only. They are readable for recovery and audit, but are not
normal workflow inputs and are never moved or deleted by the storage audit.

The sibling Go repository `../elements-viewer` owns interactive presentation
and starts the typed long-lived Elements session. It may render Elements
artifacts and responses, but it must not regenerate or reinterpret authoritative
architecture semantics.

## Expert, migration, and contributor references

The quickstart is intentionally narrow. Detailed and compatibility-oriented
material remains available here:

- [`docs/elements-lifecycle.md`](docs/elements-lifecycle.md) — current primary
  CLI workflows for greenfield, brownfield, managed evolution, maintenance,
  and CI/release verification
- [`docs/architecture/product-boundary.md`](docs/architecture/product-boundary.md)
  — authoritative ownership, simplification inventory, and measured baseline
- [`templates/agents_info.md`](templates/agents_info.md) — full expert agent
  guide, architecture boundaries, protocol, and quality gates
- [`docs/architecture/planned-intent-workflow.md`](docs/architecture/planned-intent-workflow.md)
  — compatibility-only v5 lifecycle, authoring, and migration history
- [`docs/architecture/specification-7-planned-correspondence.md`](docs/architecture/specification-7-planned-correspondence.md)
  — retained Specification 7.2 contract for explicit compatibility and recovery
- [`docs/architecture/specification-8-working-intent-correspondence.md`](docs/architecture/specification-8-working-intent-correspondence.md)
  — current-view-first working intent, lifecycle-neutral correspondence, optional pinning/acceptance, and greenfield/brownfield operation
- [`docs/reviews/specification-8-conformance.md`](docs/reviews/specification-8-conformance.md)
  — executable Specification 8 scenario and normative-requirement evidence
- [`docs/architecture/change-ledger.md`](docs/architecture/change-ledger.md) —
  append-only exact Element-change history and provider resolution
- [`docs/architecture/policy-governed-automation.md`](docs/architecture/policy-governed-automation.md)
  — historical generalized-governance design retained after retirement
- [`docs/compatibility`](docs/compatibility) — command, artifact, fixture, and
  migration compatibility contracts
- [`docs/development.md`](docs/development.md) — local workflow, quality gates,
  compatibility captures, fixture updates, and cross-repository Beads handling
- [`docs/releases.md`](docs/releases.md) — versioning, milestone evidence, and
  paired Rust-engine/Go-viewer releases

Operator installation, automation migration, data safety, and rollback are
documented in `docs/split-product-migration.md` in the sibling `elements-viewer`
repository.

Implementation work is tracked in this repository's `.beads` database.

## Repository policy

- The default and development branch is `main`.
- This repository is private during the initial port.
- Product and migration issues are coordinated in the sibling Go repository.
- Rust releases must satisfy the documented compatibility milestone gates.
