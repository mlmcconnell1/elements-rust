# elements-rust

`elements-rust` is the authoritative architecture engine for the arch-viewer
product family. It owns architecture semantics and agent-facing operations;
the sibling Go `arch-viewer` repository owns the interactive terminal UI.

## Intended responsibilities

- CCSM records, validation, identity, and registry behavior
- deterministic repository extraction
- architecture intent, reconciliation, policies, and violations
- graph analysis, impact, freshness, and applicability
- annotations, provenance, execution lineage, and context providers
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

For human-reviewed lifecycle changes, `elements-rust intent promotion` generates a
read-only proposed-to-accepted review and `elements-rust intent promote` applies it
only with the exact reviewed digest. Agents must obtain explicit human approval
before invoking the mutating command.

The persistent identity registry is updated at `.elements/elements.registry.jsonl` by
default. Robot commands consume the same typed Rust model and analysis services
as future session clients. The Go viewer may render Rust artifacts or session
responses, but must not silently regenerate them or fall back to independent Go
architecture semantics. Go-produced fixtures remain only as pinned differential
compatibility evidence during the cutover.

Implementation work is tracked in the sibling `arch-viewer` repository until
cross-repository issue ownership is established. The dependency-ordered roadmap
is stored in that repository's `.beads` database under the `rust-port` labels;
cross-repository compatibility contracts live in [`docs/compatibility`](docs/compatibility).

Contributor guidance:

- [`docs/development.md`](docs/development.md) — local workflow, quality gates,
  compatibility captures, fixture updates, and cross-repository Beads handling
- [`docs/releases.md`](docs/releases.md) — versioning, milestone evidence, and
  paired Rust-engine/Go-viewer releases
- [`docs/compatibility/compatibility-ledger.md`](docs/compatibility/compatibility-ledger.md)
  — per-surface tiers, evidence, deferred decisions, and migration impact

Operator installation, automation migration, data safety, and rollback are
documented in `docs/split-product-migration.md` in the sibling `arch-viewer`
repository.

## Repository policy

- The default and development branch is `main`.
- This repository is private during the initial port.
- Product and migration issues are coordinated in the sibling Go repository.
- Rust releases must satisfy the documented compatibility milestone gates.
