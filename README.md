# elements-rust

`elements-rust` is the authoritative architecture engine for the elements-viewer
product family. It owns architecture semantics and agent-facing operations;
the sibling Go `elements-viewer` repository owns the interactive terminal UI.

## Intended responsibilities

- CCSM records, validation, identity, and registry behavior
- deterministic repository extraction
- architecture intent, reconciliation, policies, and violations
- graph analysis, impact, freshness, and applicability
- annotations, architecture-local assessment provenance, and bounded context
- headless JSON/JSONL interfaces and robot commands
- a typed long-lived session used by the Go viewer

The Go viewer starts an `elements-rust` session, initializes a repository once,
then exchanges typed requests, responses, and events over a versioned local
protocol.

## Canonical scaffold and agent workflow

`elements-rust` is the canonical writer of deterministic architecture artifacts.
Generate and inspect a repository without invoking the Go implementation:

```bash
elements-rust scaffold --repo . --out .elements/elements.scaffold.jsonl
elements-rust .elements/elements.scaffold.jsonl --robot-summary
elements-rust .elements/elements.scaffold.jsonl --robot-rollup --scope production --compact
elements-rust .elements/elements.scaffold.jsonl --robot-cycles
```

The companion `archv` viewer may still describe scaffold authoring while the
cutover is in progress. For this repository, treat that text as compatibility
guidance: `elements-rust scaffold` owns canonical artifact creation and `archv`
owns interactive presentation.

Planned architecture intent can capture desired components at conceptual,
package, file, or function specificity and reconcile those reviewed claims with
the scaffold. See
[`docs/architecture/planned-intent-workflow.md`](docs/architecture/planned-intent-workflow.md)
for greenfield and brownfield examples, lifecycle and supersession guidance,
and copy-paste authoring and robot commands.

Policy-governed writes use versioned automation requests, external delegation
and replay authority, sealed dry-run plans, attributable reviews, receipts, and
reviewed compensation. See
[`docs/architecture/policy-governed-automation.md`](docs/architecture/policy-governed-automation.md)
for solo and team profiles, policy lifecycle, apply/retry flow, and conformance
evidence.

Durable implementation history lives in the append-only
`.elements/elements.changes.jsonl` ledger. `elements-rust change append` records
an immutable, exact Element change; `change correct`, `change invalidate`, and
`change supersede` append amendments without rewriting earlier evidence; and
`change inspect` returns both original and effective history. See
[`docs/architecture/change-ledger.md`](docs/architecture/change-ledger.md).
`elements-rust capabilities` discovers both exact read-only provider
operations. `elements-rust change resolve` emits a deterministic
`elements.change-resolution/1.0` snapshot that can be piped directly to Goals;
`elements-rust intent resolve --id <PLANNED_ID>` emits the current retained v5
revision through `elements.planned-element-resolution/1.0`, including its
content witness, lifecycle, applicability, freshness, availability, and one
typed realization state. Optional `--project-id` and context flags preserve the
Elements project/applicability boundary, and degraded results remain explicit
for missing, unavailable, stale, malformed, or incompatible inputs.

For human-reviewed lifecycle changes, `elements-rust intent promotion` generates a
read-only proposed-to-accepted review and `elements-rust intent promote` applies it
only with the exact reviewed digest. Agents must obtain explicit human approval
before invoking the mutating command.

The repository's frozen 23-record cutover used the namespaced
`elements.intent/2.0` representation aligned with system specification v4. The
current canonical stream may additionally retain reviewed
`elements.intent/3.0` revision histories and native post-cutover relationship
records. The lossless cutover retains the exact legacy bytes in
`.elements/elements.intent.v1.jsonl` and records inventory, content digests,
semantic parity, reconciliation parity, and recovery guidance in
`.elements/elements.intent.migration.json`. Use `elements-rust intent
migration-check` to verify the frozen source/report audit plus the evolved
canonical stream without writing. Native post-cutover v4 records do not
fabricate migration witnesses.

The persistent identity registry is updated at `.elements/elements.registry.jsonl` by
default. Robot commands consume the same typed Rust model and analysis services
as future session clients. The Go viewer may render Rust artifacts or session
responses, but must not silently regenerate them or fall back to independent Go
architecture semantics. Go-produced fixtures remain only as pinned differential
compatibility evidence during the cutover.

Scaffolding also represents repository-owned, textual test artifacts under
conventional `fixture`, `fixtures`, `golden`, `goldens`, `snapshots`, and
`testdata` directories. Supported formats are CSV, expected/golden text, JSON,
JSONL, snapshots, TOML, TXT, YAML, and YML. These files receive structural
`fixture` file Elements and deterministic directory-package containment without
fabricated code symbols. Unrelated files and artifacts in generated, build, VCS,
hidden provider-state, or ignored paths remain excluded.

Implementation work is tracked in this repository's `.beads` database.
Cross-repository compatibility contracts live in
[`docs/compatibility`](docs/compatibility), and paired changes must keep the
sibling `elements-viewer` repository synchronized.

Contributor guidance:

- [`docs/development.md`](docs/development.md) — local workflow, quality gates,
  compatibility captures, fixture updates, and cross-repository Beads handling
- [`docs/releases.md`](docs/releases.md) — versioning, milestone evidence, and
  paired Rust-engine/Go-viewer releases
- [`docs/compatibility/compatibility-ledger.md`](docs/compatibility/compatibility-ledger.md)
  — per-surface tiers, evidence, deferred decisions, and migration impact

Operator installation, automation migration, data safety, and rollback are
documented in `docs/split-product-migration.md` in the sibling `elements-viewer`
repository.

## Repository policy

- The default and development branch is `main`.
- This repository is private during the initial port.
- Product and migration issues are coordinated in the sibling Go repository.
- Rust releases must satisfy the documented compatibility milestone gates.
