# AGENTS.md - elements-rust

> Guidelines for AI coding agents working in this Rust codebase.

---

## RULE 0 - THE FUNDAMENTAL OVERRIDE PREROGATIVE

If I tell you to do something, even if it goes against what follows below, YOU MUST LISTEN TO ME. I AM IN CHARGE, NOT YOU.

---

## RULE NUMBER 1: NO FILE DELETION

**YOU ARE NEVER ALLOWED TO DELETE A FILE WITHOUT EXPRESS PERMISSION.** Even a new file that you yourself created. You have a horrible track record of deleting critically important files or otherwise throwing away tons of expensive work. As a result, you have permanently lost any and all rights to determine that a file or folder should be deleted.

**YOU MUST ALWAYS ASK AND RECEIVE CLEAR, WRITTEN PERMISSION BEFORE EVER DELETING A FILE OR FOLDER OF ANY KIND.**

---

## Irreversible Git & Filesystem Actions - DO NOT EVER BREAK GLASS

1. **Absolutely forbidden commands:** `git reset --hard`, `git clean -fd`, `rm -rf`, or any command that can delete or overwrite code/data must never be run unless the user explicitly provides the exact command and states, in the same message, that they understand and want the irreversible consequences.
2. **No guessing:** If there is any uncertainty about what a command might delete or overwrite, stop immediately and ask the user for specific approval. "I think it's safe" is never acceptable.
3. **Safer alternatives first:** When cleanup or rollbacks are needed, request permission to use non-destructive options (`git status`, `git diff`, `git stash`, copying to backups) before ever considering a destructive command.
4. **Mandatory explicit plan:** Even after explicit user authorization, restate the command verbatim, list exactly what will be affected, and wait for a confirmation that your understanding is correct. Only then may you execute it. If anything remains ambiguous, refuse and escalate.
5. **Document the confirmation:** When running any approved destructive command, record the exact user text that authorized it, the command actually run, and the execution time in the final response.

---

## Git Branch: ONLY Use `main`, NEVER `master`

**The default branch is `main`. The `master` branch exists only for legacy URL compatibility.**

- **All work happens on `main`**.
- **Never reference `master` in code or docs**. If you see `master` anywhere, it's a bug that needs fixing.
- **If `master` exists remotely, keep it synchronized with `main`** after pushes.

---

## Project Stage

`elements-rust` is an early-stage fork/migration project. The repository may contain planning docs before the full Rust implementation lands.

### Project and Issue History

This repository was built out of the sibling `elements-viewer` repository. Before
`elements-rust` received its own `.beads` database, Rust migration and architecture
engine work was tracked in `../elements-viewer/.beads`; in particular, see the
`arch-viewer-do4n` epic and its children for the pre-existing intent,
enrichment, reconciliation, and maintenance history. New `elements-rust` work is
tracked in this repository's `.beads` database, but agents should consult the
sibling history when a task depends on earlier design decisions or migration
context.

- Prefer docs and code that reflect the **intended MVP architecture**, not leftover `beads_viewer` domain concepts.
- If code and docs disagree, move the code toward the architecture plan instead of cargo-culting issue-tracking behavior.
- Keep the project compiling after each step once the Go module and packages are in place.
- The `beads_viewer` source repository is available locally for reference at `../beads_viewer`.
- Use `../beads_viewer` as a template source for transferable shell, TUI, graph, and robot-output patterns, but do not copy issue-tracker domain behavior blindly.

---

## Toolchain: Go & Go Modules

We use **Go Modules** in this project, never any other package manager.

- **Version target:** Go 1.25+ unless `go.mod` specifies a newer or more exact requirement.
- **Dependency source of truth:** `go.mod` / `go.sum`
- **Lockfile:** `go.sum`

### Key Commands

```bash
go build ./...
go test ./...
go test ./... -race
go vet ./...
golangci-lint run ./...
gofmt -w .
go mod tidy
```

### Planned Runtime Commands

These are the intended MVP commands. If the implementation is incomplete, treat them as target behavior.

```bash
archv .elements/elements.merged.jsonl
archv --graph
archv --focus file:pkg/loader/loader.go
archv --robot-summary
archv --robot-node file:pkg/loader/loader.go
archv --robot-cycles
archv scaffold --repo . --language go --out .elements/elements.scaffold.jsonl
```

### Probable Core Dependencies

Reuse the transferable parts of `beads_viewer` where they still fit the new domain:

- `charmbracelet/bubbletea` for the TUI event loop
- `charmbracelet/lipgloss` for terminal styling
- `charmbracelet/bubbles` for common TUI components
- `glamour` or equivalent for markdown rendering if rich details remain useful
- graph/analysis libraries only where they genuinely simplify traversal or SCC/cycle work

Do not keep a dependency just because `beads_viewer` used it. The architecture domain is different.

---

## Code Editing Discipline

### No Script-Based Code Rewrites

**NEVER** run a script that mass-edits code files in this repo. Brittle regex or ad hoc transformations create more problems than they solve.

- Make code changes manually.
- For repetitive changes, work methodically and verify each area.
- For subtle migrations, prefer smaller patches that keep the project compiling.

### No File Proliferation

Revise existing code files in place whenever practical.

**NEVER** create variants like:

- `main_v2.go`
- `graph_new.go`
- `loader_rewrite.go`

New files are for genuinely new functionality such as the new schema/model/plugin packages described in the MVP plan.

---

## Backwards Compatibility

We do not care about backwards compatibility with `beads_viewer` behavior if it conflicts with the new product direction.

- Prefer deletion or replacement over awkward compatibility shims.
- Do not preserve issue-tracker terminology, data shapes, or UI language unless there is a concrete migration reason.
- The important continuity is shell quality, graph ergonomics, and robot output discipline, not domain compatibility.

---

## Compiler Checks

**After any substantive code changes, verify that no errors were introduced:**

```bash
go build ./...
go vet ./...
gofmt -l .
```

If tests exist for the touched packages, run them too. Fix root causes, not just the first visible symptom.

---

## Testing

### Testing Policy

Every package should include `_test.go` files alongside the implementation when practical. Cross-package integration tests belong in `tests/`. Snapshot-style fixtures can live in `testdata/`.

### Target Test Areas

- `pkg/schema`: record validation and version handling
- `pkg/loader`: JSONL parsing, normalization, malformed-input handling
- `pkg/graph`: adjacency and reverse-adjacency correctness
- `pkg/analysis`: SCCs, cycles, topo sort, shortest path, fan-in/fan-out
- `pkg/robot`: stable JSON contracts
- `pkg/plugins/api`: registry behavior
- `pkg/plugins/goextract`: deterministic facts against sample Go files

### Recommended Fixtures

- Acyclic Go repo
- Go repo with a package cycle
- Mixed test/generated files
- Unresolved imports
- Package with `main`

### Test Commands

```bash
go test ./...
go test ./... -v
go test ./... -race
go test ./... -cover
go test ./pkg/analysis/... -v
go test ./pkg/plugins/... -v
```

### Testing Principles

- Use table-driven tests for validation and analysis cases.
- Use snapshot tests for robot output where stability matters.
- Use `t.TempDir()` for temp repos and synthetic fixtures.
- Keep extractor tests conservative: reward correctness over overreach.

---

## Third-Party Library Usage

If you are not completely sure how to use a third-party library, **search the latest official documentation** before coding against it.

For parsing and extraction:

- Prefer Go standard library parsing/AST support before adopting heavier tools.
- Avoid introducing out-of-process plugin systems or heavyweight static-analysis dependencies in the MVP.

---

## elements-viewer - Companion Project

`elements-viewer` is the terminal-first companion viewer for source repositories. The MVP centers on a normalized JSONL architecture graph plus deterministic scaffold extraction and optional AI enrichment.

### Product Goal

Build a CLI/TUI tool that can:

- load a repo architecture description from JSONL
- show top-level structure and dependency relationships
- let a human explore files and packages from a terminal, including over SSH
- emit machine-readable JSON for agents and automation
- scaffold deterministic facts from source code via language plugins
- merge or overlay those facts with AI-generated semantic summaries

### Scope Boundary

`elements-viewer` is for **repository architecture exploration**.

- It is **not** a full static analyzer.
- It is **not** a runtime tracer.
- It is **not** an issue tracker.
- It must stay useful even when only deterministic scaffold data exists.

### Core Workflow

```text
repo
  -> deterministic scaffold extractor plugin(s)
  -> .elements/elements.scaffold.jsonl
  -> AI enrichment pass
  -> .elements/elements.annotations.jsonl
  -> runtime overlay in archv
  -> optional .elements/elements.merged.jsonl presentation export
  -> elements-viewer TUI / robot commands
```

### Design Principles

- Deterministic extractors produce **facts**.
- AI produces **summaries, layer labels, inferred relationships, and notes**.
- The viewer consumes a normalized schema regardless of origin.
- Reverse dependencies are computed, not stored redundantly in canonical JSONL.
- Mergeability matters more than completeness in the first version.

---

## Repository Model

### Node Kinds

Support these from the beginning:

- `file`
- `package`
- `symbol` reserved for later

The MVP requires only `file`.

### Identity Rules

- File: `file:<repo-relative-path>`
- Package: `package:<repo-relative-package-path>`
- Symbol later: `symbol:<path>#<name>`

### Required Record Fields for MVP

- `schema_version`
- `id`
- `kind`
- `path`
- `language`
- `display_name`
- `summary` (may be blank in scaffold output)
- `depends_on`
- `facts.loc`
- `facts.is_test`
- `facts.is_generated`

### Edge Rules

Edges are directed structured objects, not raw strings.

Allowed `kind` values for MVP:

- `direct_import`
- `package_reference`
- `inherits_from`
- `calls_into`
- `implements`
- `contains`
- `generated_from`
- `inferred`

Allowed `source` values:

- `deterministic`
- `ai`
- `merged`

Never blur grounded facts and inferred relationships.

---

## Planned Package Layout

```text
cmd/archv
internal/datasource/
pkg/schema/
pkg/model/
pkg/loader/
pkg/graph/
pkg/analysis/
pkg/ui/
pkg/robot/
pkg/plugins/
pkg/plugins/api/
pkg/plugins/goextract/
tests/
testdata/
```

### Package Responsibilities

- `cmd/archv`: entrypoint, flags, config, command dispatch
- `internal/datasource`: repo walking, ignore rules, root detection
- `pkg/schema`: JSONL structs and validation
- `pkg/model`: normalized nodes and edges
- `pkg/loader`: parse and normalize input records
- `pkg/graph`: adjacency and reverse-adjacency indexes
- `pkg/analysis`: SCCs, cycles, fan-in/fan-out, topo sort, shortest path, rollups
- `pkg/ui`: list/detail/graph views, navigation, filtering
- `pkg/robot`: stable machine-readable outputs
- `pkg/plugins/api`: plugin interfaces and registry
- `pkg/plugins/goextract`: deterministic Go extraction

---

## Robot Mode for Agents

**Use `--robot-*` flags in agent contexts.** Bare `archv` is for the interactive TUI.

### Start Here

```bash
archv --robot-summary
```

This should become the default orientation call for agents. It is intended to return repo stats, major components, languages, node counts, and top-level structure.

### Planned Robot Commands

| Command | Returns |
|---------|---------|
| `archv --robot-summary` | Repo stats, major components, top-level directories |
| `archv --robot-node <id>` | One node with direct and reverse dependencies |
| `archv --robot-graph` | Graph export as JSON, later DOT/Mermaid |
| `archv --robot-cycles` | SCCs and cycle listings |
| `archv --robot-hotspots` | High fan-in, high fan-out, bridge-like nodes |
| `archv --robot-layers` | Layer groupings and violations |
| `archv --robot-search <query>` | Path/summary/symbol/tag search |
| `archv --robot-diff --old old.jsonl --new new.jsonl` | Added, removed, changed nodes and edges |

### Planned Scaffold Commands

```bash
archv scaffold --repo . --out .elements/elements.scaffold.jsonl
archv scaffold --repo . --language go --out .elements/elements.scaffold.jsonl
```

### Agent Expectations

- Keep robot JSON explicit and stable.
- Prefer additive fields over ambiguous overloaded output.
- Make confidence and provenance visible.
- Do not make AI a runtime dependency for viewing scaffold data.

---

## TUI Expectations

Preserve the interaction model that transfers well from `beads_viewer`:

- list/detail exploration
- graph as a first-class mode
- fast keyboard navigation
- search and filtering
- terminal-first ergonomics over SSH

### Minimum Views

- File/package list view
- Detail pane
- Graph pane

### Minimum Filters

- path prefix
- language
- kind
- test/non-test
- generated/non-generated
- architectural layer
- cycle membership

---

## Plugin Architecture

The plugin system should be lightweight and in-process for the MVP.

### Rules

- Plugins emit **facts**, not polished prose.
- Go is the reference implementation.
- Package rollups are optional.
- Parse confidence and warnings must be preserved.
- Be conservative with inferred dependencies.

### Go Extractor Rules

For MVP, the Go plugin should always try to emit:

- repo-relative path
- language
- package name
- module name when known
- imports
- top-level symbols
- `main` presence
- test/generated flags
- line count
- parse warnings and confidence

Avoid pretending to know exact cross-file call relationships when the data does not justify it.

---

## Migration Rules from `beads_viewer`

### Reuse

- CLI/TUI shell
- graph-oriented interaction model
- search/filter/focus concepts
- robot/JSON output discipline
- generic traversal and visualization patterns

### Replace

- issue/bead terminology
- sprint, burndown, priority, labels, triage logic
- work-management forecasting
- issue-specific command names and pane labels

### Add

- architecture nodes and dependency edges
- summaries, layers, and confidence metadata
- reverse dependencies and graph metrics
- language plugin registry
- scaffold -> enrichment -> merged dataset workflow

---

## Recommended Execution Order

1. Rename branding and binary from `bv` to `archv`.
2. Introduce `pkg/schema`, `pkg/model`, and `pkg/graph`.
3. Add the architecture JSONL loader.
4. Make a basic file list/detail view work.
5. Point graph mode at architecture nodes and edges.
6. Add `--robot-summary` and `--robot-node`.
7. Add cycles and hotspot analysis.
8. Delete or quarantine issue-specific analysis.
9. Add plugin API and registry.
10. Add the Go extractor.
11. Add self-host fixtures and tests.
12. Document scaffold -> enrichment workflow.

---

## Definition Of Done For The MVP

- `archv` builds and runs cleanly
- `archv .elements/elements.scaffold.jsonl` opens a usable TUI
- graph mode works for file dependency exploration
- robot commands return stable architecture JSON
- the Go plugin can scaffold the project's own source tree
- scaffold output can be enriched by an agent without schema changes

---

## Logging & Console Output

- TUI output should go through the view/styling layer, not raw prints.
- Robot mode writes machine-readable output to stdout.
- Diagnostics and errors go to stderr.
- Wrap errors with context using `fmt.Errorf("context: %w", err)`.

---

## Landing The Plane

When ending a work session:

1. Record any follow-up work still needed.
2. Run the appropriate quality gates for changed code.
3. Update docs or fixtures if the schema/command surface changed.
4. Summarize what is implemented versus still planned.

Early-stage projects drift easily. Keep the docs, commands, and code aligned.

<!-- br-agent-instructions-v1 -->

---

## Beads Workflow Integration

This project uses [beads_rust](https://github.com/Dicklesworthstone/beads_rust) (`br`) for issue tracking. Issues are stored in `.beads/` and tracked in git.

### Essential Commands

```bash
# View ready issues (open, unblocked, not deferred)
br ready

# List and search
br list --status=open # All open issues
br show <id>          # Full issue details with dependencies
br search "keyword"   # Full-text search

# Create and update
br create --title="..." --description="..." --type=task --priority=2
br update <id> --status=in_progress
br close <id> --reason="Completed"
br close <id1> <id2>  # Close multiple issues at once

# Sync with git
br sync --flush-only  # Export DB to JSONL
br sync --status      # Check sync status
```

### Workflow Pattern

1. **Start**: Run `br ready` to find actionable work
2. **Claim**: Use `br update <id> --status=in_progress`
3. **Work**: Implement the task
4. **Complete**: Use `br close <id>`
5. **Sync**: Always run `br sync --flush-only` at session end

### Key Concepts

- **Dependencies**: Issues can block other issues. `br ready` shows only open, unblocked work.
- **Priority**: P0=critical, P1=high, P2=medium, P3=low, P4=backlog (use numbers 0-4, not words)
- **Types**: task, bug, feature, epic, chore, docs, question
- **Blocking**: `br dep add <issue> <depends-on>` to add dependencies

### Session Protocol

**Before ending any session, run this checklist:**

```bash
git status              # Check what changed
git add <files>         # Stage code changes
br sync --flush-only    # Export beads changes to JSONL
git commit -m "..."     # Commit everything
git push                # Push to remote
```

### Best Practices

- Check `br ready` at session start to find available work
- Update status as you work (in_progress → closed)
- Create new issues with `br create` when you discover tasks
- Use descriptive titles and set appropriate priority/type
- Always sync before ending session

<!-- end-br-agent-instructions -->

<!-- bv-agent-instructions-v2 -->

---

## Beads Workflow Integration

This project uses [beads_rust](https://github.com/Dicklesworthstone/beads_rust) (`br`) for issue tracking and [beads_viewer](https://github.com/Dicklesworthstone/beads_viewer) (`bv`) for graph-aware triage. Issues are stored in `.beads/` and tracked in git.

### Using bv as an AI sidecar

bv is a graph-aware triage engine for Beads projects (.beads/beads.jsonl). Instead of parsing JSONL or hallucinating graph traversal, use robot flags for deterministic, dependency-aware outputs with precomputed metrics (PageRank, betweenness, critical path, cycles, HITS, eigenvector, k-core).

**Scope boundary:** bv handles *what to work on* (triage, priority, planning). `br` handles creating, modifying, and closing beads.

**CRITICAL: Use ONLY --robot-* flags. Bare bv launches an interactive TUI that blocks your session.**

#### The Workflow: Start With Triage

**`bv --robot-triage` is your single entry point.** It returns everything you need in one call:
- `quick_ref`: at-a-glance counts + top 3 picks
- `recommendations`: ranked actionable items with scores, reasons, unblock info
- `quick_wins`: low-effort high-impact items
- `blockers_to_clear`: items that unblock the most downstream work
- `project_health`: status/type/priority distributions, graph metrics
- `commands`: copy-paste shell commands for next steps

```bash
bv --robot-triage        # THE MEGA-COMMAND: start here
bv --robot-next          # Minimal: just the single top pick + claim command

# Token-optimized output (TOON) for lower LLM context usage:
bv --robot-triage --format toon
```

#### Other bv Commands

| Command | Returns |
|---------|---------|
| `--robot-plan` | Parallel execution tracks with unblocks lists |
| `--robot-priority` | Priority misalignment detection with confidence |
| `--robot-insights` | Full metrics: PageRank, betweenness, HITS, eigenvector, critical path, cycles, k-core |
| `--robot-alerts` | Stale issues, blocking cascades, priority mismatches |
| `--robot-suggest` | Hygiene: duplicates, missing deps, label suggestions, cycle breaks |
| `--robot-diff --diff-since <ref>` | Changes since ref: new/closed/modified issues |
| `--robot-graph [--graph-format=json\|dot\|mermaid]` | Dependency graph export |

#### Scoping & Filtering

```bash
bv --robot-plan --label backend              # Scope to label's subgraph
bv --robot-insights --as-of HEAD~30          # Historical point-in-time
bv --recipe actionable --robot-plan          # Pre-filter: ready to work (no blockers)
bv --recipe high-impact --robot-triage       # Pre-filter: top PageRank scores
```

### br Commands for Issue Management

```bash
br ready              # Show issues ready to work (no blockers)
br list --status=open # All open issues
br show <id>          # Full issue details with dependencies
br create --title="..." --type=task --priority=2
br update <id> --status=in_progress
br close <id> --reason="Completed"
br close <id1> <id2>  # Close multiple issues at once
br sync --flush-only  # Export DB to JSONL
```

### Workflow Pattern

1. **Triage**: Run `bv --robot-triage` to find the highest-impact actionable work
2. **Claim**: Use `br update <id> --status=in_progress`
3. **Work**: Implement the task
4. **Complete**: Use `br close <id>`
5. **Sync**: Always run `br sync --flush-only` at session end

### Key Concepts

- **Dependencies**: Issues can block other issues. `br ready` shows only unblocked work.
- **Priority**: P0=critical, P1=high, P2=medium, P3=low, P4=backlog (use numbers 0-4, not words)
- **Types**: task, bug, feature, epic, chore, docs, question
- **Blocking**: `br dep add <issue> <depends-on>` to add dependencies

### Session Protocol

```bash
git status              # Check what changed
git add <files>         # Stage code changes
br sync --flush-only    # Export beads changes to JSONL
git commit -m "..."     # Commit everything
git push                # Push to remote
```

<!-- end-bv-agent-instructions -->

<!-- archv-agent-instructions-v1 -->

---
## Architecture Workflow Integration

  This project uses [elements-viewer](https://github.com/mlmcconnell1/elements-viewer) (`archv`) as a terminal-first architecture explorer for source repositories. It loads deterministic scaffold data from `.elements/elements.scaffold.jsonl`, overlays AI annotations from `.elements/elements.annotations.jsonl`, and exposes stable machine-readable outputs for agents.

  ### Using archv as an AI sidecar

  `archv` is the architecture-context tool for this repo. Use it when you need to understand:

  - top-level structure
  - file and package relationships
  - dependency edges and reverse dependencies
  - architectural layers
  - cycles, hotspots, and graph shape
  - which tracked nodes still need enrichment

  **Scope boundary:** `archv` helps with repository structure and architecture context. It does not replace source reading, tests, or issue tracking.

  **CRITICAL: Use ONLY `--robot-*` flags in agent workflows.** Bare `archv` launches an interactive TUI and can block your session.

  ### The Workflow: Start With Orientation

  **`archv --robot-rollup --scope=production --compact` is the agent-oriented orientation entry point.** It returns subsystems, dominant entrypoints, bridge nodes, and a small ranked inspection order with reasons. `archv --robot-summary` remains useful for raw counts and freshness state.

  ```bash
  archv --robot-rollup --scope=production --compact
  archv --robot-summary
  archv --robot-node path/to/file.go         # accepts repo-relative paths
  archv --robot-search "query" --kinds=file,package --limit=20
  archv --robot-graph --kinds=file,package   # 90%+ smaller than unfiltered
  archv --robot-cycles
  archv --robot-hotspots --kinds=file,package --limit=10
  archv --robot-layers --kinds=file,package
  archv --robot-impact                       # blast radius from working-tree changes
  archv --robot-impact --base-ref main       # ref-pair diff vs HEAD

  ### Robot Output Filters

  Most robot commands accept these filters to keep output bounded and on-topic:
  - `--scope all|production|tests` (drops tests/generated when production)
  - `--kinds file,package,symbol,module,crate_target` (use `file,package` to suppress structural and symbol noise)
  - `--limit N` (cap result lists)
  - `--compact` (drops follow-ups and tightens long lists)

  ### Common archv Commands

  # Refresh deterministic architecture facts
  archv scaffold --repo . --out .elements/elements.scaffold.jsonl

  # Find records still missing enrichment
  archv enrich pending --summary
  archv enrich pending --jsonl
  archv enrich pending --scope packages --summary

  # Prepare context for enrichment work
  archv enrich request --pending
  archv enrich request --scope packages --pending --compact
  archv enrich request --id file:path/to/file.go

  # Add or import enrichment
  archv enrich upsert --id file:path/to/file.go --summary "..." --layer domain --confidence 0.90
  archv enrich import --stdin < generated.overlay.jsonl

  ### Workflow Pattern

  1. Orient: Run archv --robot-rollup --scope=production --compact (or --robot-summary for raw counts)
  2. Inspect: Use --robot-node (accepts repo-relative paths), --robot-graph, --robot-cycles, --robot-hotspots, and --robot-layers
  3. Change scope: Run archv --robot-impact (working tree), --staged (index), or --base-ref X --head-ref Y for ref pairs
  4. Refresh facts: If the repo structure changed, regenerate the scaffold with archv scaffold
  5. Maintain enrichment: Use archv enrich pending, archv enrich request, and archv enrich upsert / archv enrich import
  6. Verify: Re-run the relevant archv --robot-* commands after updating artifacts

  Use the robot output filters (--scope, --kinds, --limit, --compact) on summary, search, layers, hotspots, graph, and rollup. They keep token use bounded without losing fidelity.

  ### Enrichment Maintenance Requirements

  If you add a new source file, test file, or package, you MUST update the repo's archv artifacts in the same change.

  Minimum required workflow:

  # 1. Refresh scaffold facts
  archv scaffold --repo . --out .elements/elements.scaffold.jsonl

  # 2. Check what still needs enrichment
  archv enrich pending --summary
  archv enrich pending --jsonl

  # 3. Add enrichment for the new or changed nodes
  archv enrich upsert --id file:path/to/new_file.go --summary "..." --layer ... --confidence ...
  # or generate/import a batch:
  archv enrich import --stdin < generated.overlay.jsonl

  Agent expectations:

  - If you add a new production file, add enrichment for it.
  - If you add a new test file or package and the repo tracks enrichment for those nodes, update that enrichment too.
  - Do not leave newly introduced tracked nodes in a permanently pending enrichment state without noting it.
  - Commit the updated .elements/ artifacts alongside the code change.

  ### Best Practices

  - Prefer archv output over guessing architecture from filenames or imports alone.
  - Treat scaffold data as deterministic facts and enrichment as AI-owned semantic overlay.
  - Use archv enrich pending to detect coverage gaps instead of assuming tracked artifacts are current.
  - If adjacent enrichment exists, assume archv will overlay it automatically when loading the scaffold.

<!-- end-archv-agent-instructions -->

---

## Landing the Plane (Session Completion)

**When ending a work session**, you MUST complete ALL steps below. Work is NOT complete until `git push` succeeds.

**MANDATORY WORKFLOW:**

1. **File issues for remaining work** - Create beads for anything that still needs follow-up.
2. **Run quality gates** (if code changed) - Tests, vetting, builds, and formatting checks.
   - Full quality gate command: `go test ./... && go test ./... -race && go vet ./... && golangci-lint run ./... && go build ./... && test -z "$(gofmt -l .)"`
3. **Update issue status** - Close finished work and update in-progress items.
4. **PUSH TO REMOTE** - This is MANDATORY:
   ```bash
   git status
   git add <files>
   git commit -m "<describe code changes>"
   git pull --rebase
   br sync --flush-only
   git add .beads/
   git commit -m "sync beads"  # if .beads/ changed
   git push
   git status  # MUST show "Your branch is up to date with 'origin/main'."
   ```
5. **Clean up** - Clear temporary stashes you created for this session, and prune remote branches only when doing so complies with the repo's destructive-action rules.
6. **Verify** - All changes committed AND pushed.
7. **Hand off** - Provide context for the next session.

**CRITICAL RULES:**
- Work is NOT complete until `git push` succeeds
- NEVER stop before pushing - that leaves work stranded locally
- NEVER say "ready to push when you are" - YOU must push
- If push fails, resolve and retry until it succeeds
