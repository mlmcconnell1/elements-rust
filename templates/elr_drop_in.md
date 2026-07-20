<!-- elr-agent-instructions-v1 -->

---

## Elements Workflow Integration

This project uses elements-rust to maintain an architecture reference and guard against architectural drift caused by multiple agents working on the project in parallel.

`elr` is the installed command alias for `elements-rust`; both names invoke the same architecture engine. Examples below use `elements-rust` for portability.

**Scope boundary:** `elr` handles the architectural shape of the codebase (packages, files, functions, dependencies).

`br` handles work state: creating, modifying, and closing beads.


### What elements-rust provides

`elements-rust` builds a deterministic model of a repository's files, packages, symbols, dependencies, and intended architecture. Agents can query that model for focused context instead of inferring architecture from filenames alone.

A typical agent workflow is:

1. Orient with `--robot-context "<task>"` or `--robot-rollup`.
2. Inspect relevant nodes and relationships.
3. Use `--robot-impact` to assess working-tree changes.
4. Refresh the scaffold when source files, packages, or dependencies change.

Treat `.elements/elements.scaffold.jsonl` as generated facts, `.elements/elements.registry.jsonl` as persistent identity state, and `.elements/elements.annotations.jsonl` as preserved semantic context. Do not hand-edit generated scaffold or registry files.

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
