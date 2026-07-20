<!-- elr-agent-instructions-v1 -->

---

## Elements Workflow Integration

This project uses elements-rust to maintain an architecture reference and guard against architectural drift caused by multiple agents working on the project in parallel.

**Scope boundary:** `elr` handles the architectural shape of the codebase (packages, files, functions, dependencies).

`br` handles work state: creating, modifying, and closing beads.

### Agent command quick reference

- Discover the supported machine interface with `elements-rust --robot-help`.
- Orient with `--robot-summary`, `--robot-rollup`, or task-focused `--robot-context`.
- Inspect architecture with `--robot-node`, `--robot-search`, `--robot-graph`, `--robot-cycles`, `--robot-hotspots`, and `--robot-layers`.
- Analyze change and dependency risk with `--robot-impact`, `--robot-shortest-path`, `--robot-topo-sort`, and `--robot-violations`.
- Inspect planned architecture with `--robot-plan`, `--robot-plan-node`, and `--robot-reconcile`.
- Refresh deterministic facts with `elements-rust scaffold --repo . --out .elements/elements.scaffold.jsonl`.
- Maintain semantic annotations with `elements-rust enrich pending|request|upsert|import|audit`.
- Keep agent output bounded with `--scope`, `--kinds`, `--limit`, `--compact`, and `--format json|toon`.

<!-- end-elr-agent-instructions -->
