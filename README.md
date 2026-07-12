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
cross-repository issue ownership is established.
