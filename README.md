# arch-rust

`arch-rust` is the authoritative architecture engine for the arch-viewer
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

The Go viewer starts an `arch-rust` session, initializes a repository once,
then exchanges typed requests, responses, and events over a versioned local
protocol.

Implementation work is tracked in the sibling `arch-viewer` repository until
cross-repository issue ownership is established. The dependency-ordered roadmap
is stored in that repository's `.beads` database under the `rust-port` labels;
cross-repository compatibility contracts live in [`docs/compatibility`](docs/compatibility).

Contributor guidance:

- [`docs/development.md`](docs/development.md) — local workflow, quality gates,
  compatibility captures, fixture updates, and cross-repository Beads handling
- [`docs/releases.md`](docs/releases.md) — versioning, milestone evidence, and
  paired Rust-engine/Go-viewer releases

## Repository policy

- The default and development branch is `main`.
- This repository is private during the initial port.
- Product and migration issues are coordinated in the sibling Go repository.
- Rust releases must satisfy the documented compatibility milestone gates.
