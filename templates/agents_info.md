<!-- elements-rust-agent-instructions-v1 -->
---

## elements-rust Agent Guide

`elements-rust` is the authoritative architecture engine for the elements-viewer product
family. It owns architecture semantics, deterministic extraction, structural
analysis, v6 reconciliation, bounded machine output, and the long-lived viewer session.
The sibling Go repository, `../elements-viewer`, owns the interactive terminal UI.

Do not move semantic decisions into the Go viewer or reproduce Rust behavior
there. The viewer may render Rust artifacts and session responses, but Rust is
the canonical implementation.

### Toolchain and Workspace

This is a Cargo workspace using Rust 2024 and the toolchain pinned in
`rust-toolchain.toml`. The current minimum supported Rust version is 1.96.1.
Do not update the toolchain pin or dependencies incidentally.

The primary dependency direction and session boundary are:

```text
elements-cli -> elements-app -> elements-core -> elements-schema
elements-cli -> elements-session-server
elements-session-server -> elements-app
elements-session-server -> elements-schema
elements-session-server -> elements-session-protocol
```

- `elements-schema`: versioned wire records, annotations, CCSM and intent schemas,
  identity types, and validation.
- `elements-core`: normalized model, JSONL, registries, deterministic Rust/Go/Python
  extraction, overlays, lineage, intent, graph indexes, and algorithms.
- `elements-app`: transport-independent scaffold, freshness, impact,
  reconciliation, architecture-decision, and structural-query services.
- `elements-cli`: the `elements-rust` binary; argument parsing, process I/O, output
  formats, diagnostics, and exit behavior.
- `elements-session-protocol`: language-neutral JSON-RPC request, response, event,
  and error types for viewer session protocol 1.0.
- `elements-session-server`: the `elements-session` binary and long-lived framed stdio
  server used by the Go viewer.

Keep dependencies flowing inward through these boundaries. Application and
transport layers should call shared core services rather than reimplementing
algorithms or output semantics.

### Start With Explicit Structural Anchors

Before editing, preserve unrelated work, interpret the task with the agent or
Rosetta, and use repository-native search to select an exact structural anchor:

```bash
git status --short --branch
rg -n "ReconciliationService" crates
elements-rust node crates/elements-core/src/reconciliation_v6.rs
elements-rust impact
```

Goals owns desired functionality, Elements owns reviewed architecture and
structural facts, and Beads owns realization work. Rosetta reads all three for
cross-provider orientation. Task prose and `rg`/search interpretation belong to
the agent or Rosetta; Elements answers deterministic questions about an exact
ID, path, symbol, planned assertion, or witnessed change.

Machine responses are schema-versioned and bounded. Treat continuation tokens
as opaque and restart a query if a token is rejected as stale after input or
filter changes. Inspect the callable surface with `elements-rust --help` and a
specific response contract with `elements-rust <COMMAND> --help`.

Use the canonical primary verbs in agent workflows. If the installed binary may
not represent the checkout, use `cargo run -q -p elements-cli --` in its place.

Product and migration work is tracked in the local `.beads` database:

```bash
cd ../elements-rust
bv --robot-triage
br show <issue>
br update <issue> --status=in_progress
```

Use `bv` only with `--robot-*` flags. Return to `elements-rust` before changing Rust
files. Cross-repository work must leave both repositories independently
buildable and record both commit IDs in the bead or handoff.

### Canonical Scaffold and Structural Commands

`elements-rust` is the canonical writer of deterministic architecture artifacts.
The default scaffold and persistent identity registry are
`.elements/elements.scaffold.jsonl` and `.elements/elements.registry.jsonl`.

```bash
elements-rust scaffold --repo .
elements-rust summary
elements-rust node crates/elements-core/src/graph.rs
elements-rust search graph --kinds file,package
elements-rust graph crates/elements-core/src/graph.rs --scope production --compact
elements-rust cycles
elements-rust layers
elements-rust impact
```

Shared structural filters include `--scope all|production|tests`, `--kinds`,
`--path-prefix`, `--language`, `--is-test`, `--is-generated`, `--layer`,
`--in-cycle`, `--package`, repeatable `--tag`, `--limit`, `--compact`, and
`--format json|toon`. Repository-aware impact also
supports `--staged`, `--base-ref`, `--head-ref`, and `--max-depth`.

Structural reads report content-based freshness without writing. Use
`elements-rust scaffold --repo .` to refresh generated facts and
`elements-rust scaffold --repo . --check` to verify them without replacement.

`reconcile` and `explain` discover `.elements/elements.v6.jsonl` and
`.elements/elements.changes.jsonl` from the repository root. Override those
paths only for deliberate offline evaluation.

### Specification 8 current-view-first workflow

Use the current effective working-intent view for ordinary planning and
comparison. Acceptance is optional governance and reproducibility; it is not
required before an agent can inspect, derive, edit, resolve, reconcile, or
visualize intent.

```bash
elr intent view --working-intent --repo .
elr intent derive --repo . --input working-derivation.json
elr correspondence resolve-batch --repo . --input working-state.json
elr reconcile --working-intent --repo . --input working-state.json
```

Working and proposed lifecycles remain eligible for read-only resolution.
Complete empty observation coverage reports planned greenfield targets as
`not_yet_realized`; partial coverage weakens only claims that depend on the
unseen scope. A missing explicit root produces a reported virtual root for
read-only hierarchy and containment evaluation.

Reads, derivation previews, scaffold refresh, reconciliation, and explanation
must not silently create accepted authority or rewrite v6/v7 history. Pin the
current view explicitly when a reproducible snapshot is needed, and accept
that exact pin only for an attributable governance decision. The Specification
7.2 as-built bootstrap workflow remains an optional governed migration path,
not the price of admission for useful correspondence.

The runnable derivation, observation-state, pin, and receipt-bound acceptance
payloads are maintained in
[`docs/elements-lifecycle.md`](../docs/elements-lifecycle.md#current-view-first-working-intent).

See [`docs/reviews/specification-8-conformance.md`](../docs/reviews/specification-8-conformance.md)
for the executable scenario and normative-requirement evidence map.

For an Elements-owned architecture mutation, `plan` retains the exact preview
for digest lookup; `approve` and `apply` then identify it without resubmitting
the proposal:

```bash
elements-rust plan --input proposal.json
elements-rust approve <PLAN_DIGEST> --actor user:reviewer \
  --reason "reviewed exact plan" --decided-at 2026-07-30T04:00:00Z
elements-rust apply <PLAN_DIGEST> --actor user:reviewer \
  --applied-at 2026-07-30T04:01:00Z
```

Use `plan --ephemeral` for a write-free preview. Never infer the actor,
decision time, or application time; keep them explicit and attributable.

### Enrichment Workflow

Deterministic scaffold facts and semantic annotations are separate. Do not put
AI summaries into extraction or present inferred relationships as grounded
facts.

```bash
elements-rust enrich pending --summary
elements-rust enrich pending --jsonl
elements-rust enrich request --pending --compact
elements-rust enrich request --id file:path/to/file.rs
elements-rust enrich upsert --id file:path/to/file.rs --summary "..." --layer domain --confidence 0.90
elements-rust enrich import --stdin < annotations.jsonl
elements-rust enrich audit
```

If source structure changes and committed `.elements` artifacts are in scope,
refresh the scaffold, inspect pending enrichment, and commit corresponding
registry/annotation changes. Preserve stable identities through the registry;
do not hand-edit generated scaffold or compatibility captures.

### Session Boundary

The production viewer entry point is `elements-rust session`. It uses JSON-RPC 2.0
messages framed as `Content-Length: N\r\n\r\n` plus exactly `N` UTF-8 JSON bytes.
Protocol fixtures live under `protocol/`; Rust bindings live in
`elements-session-protocol`.

- `initialize` must occur before session requests.
- `session/open` creates an opaque session ID and revisioned model.
- Mutations preserve request order and publish revision/invalidation events.
- Pagination tokens are opaque and scoped to request, session, and revision.
- Cancellation is best effort; clients must still reject stale responses.
- Shutdown is two phase: request `shutdown`, then notify `exit`.
- Stdout is reserved exclusively for protocol frames; diagnostics use stderr.

Changes to framing, methods, version negotiation, errors, paging, revisions, or
events require protocol fixture and compatibility review.

### Semantic and Output Invariants

- Canonical output must be deterministic. Never depend on hash-map iteration or
  graph-library node order; use ordered collections or explicit final sorting.
- `unsafe` code is forbidden workspace-wide.
- Libraries return typed errors and never print directly.
- Machine stdout contains only declared JSON, JSONL, or TOON. Session stdout
  contains only framed protocol messages. Human diagnostics go to stderr.
- Machine clients branch on stable error `kind`, numeric `code`, and structured
  `details`, never on human-readable `message` text.
- Preserve provenance, confidence, parse warnings, and grounded-versus-inferred
  distinctions across extraction, overlays, and presentation exports.
- Prefer additive compatible fields. Changes to schemas, identity, machine output,
  or the Go/Rust boundary require explicit compatibility evidence.

### Editing and Testing

Make focused changes in existing files when practical. Add a new file only for
a real module or fixture boundary. Never delete files, discard user changes, or
run destructive Git/filesystem commands without explicit written permission.
Work only on `main`.

Run focused tests during development, then the full Rust gates for substantive
changes:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo build --workspace --all-features
```

For compatibility-sensitive changes, also run:

```bash
tools/compat/verify-go-baseline.sh
tools/compat/check-conformance.sh
```

Update fixtures only for intentional observable behavior changes. Never
hand-edit captured baseline output. Explain differences and update the relevant
compatibility policy or ledger alongside the implementation.

### Landing Work

Commit and push Rust changes first:

```bash
git status
git add <changed-files>
git commit -m "<description>"
git pull --rebase
git push
git status
```

Then close or update the issue in `elements-rust`, run `br sync --flush-only`,
commit changed `.beads/` data if any, and push the repository. Finish with every
changed repository clean and synchronized with
`origin/main`. Record remaining work as beads rather than only in prose.

<!-- end-elements-rust-agent-instructions -->
