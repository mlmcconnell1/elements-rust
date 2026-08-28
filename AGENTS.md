# AGENTS.md

> Guidelines for AI coding agents working in this codebase.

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

## Code Editing Discipline

### No Script-Based Code Rewrites

**NEVER** run a script that mass-edits code files in this repo. Brittle regex or ad hoc transformations create more problems than they solve.

- Make code changes manually.
- For repetitive changes, work methodically and verify each area.
- For subtle migrations, prefer smaller patches that keep the project compiling.

### No File Proliferation

Revise existing code files in place whenever practical.

**NEVER** create variants like:

- `main_v2`
- `graph_new`
- `loader_rewrite`

New files are for genuinely new functionality as described in the MVP plan.

---

## Backwards Compatibility

We generally do not care about backwards compatibility with previous version behavior if it conflicts with the new product direction.  Always check first before assuming backwards compatibility should be maintained.

---

## Compiler Checks

**After any substantive code changes, verify that no errors were introduced:**

If tests exist for the touched packages, run them too. Fix root causes, not just the first visible symptom.

---

## Testing

### Testing Policy

Every package should include test files alongside the implementation when practical. Cross-package integration tests belong in `tests/`. Snapshot-style fixtures can live in `testdata/`.

### Testing Principles

- Use table-driven tests for validation and analysis cases.
- Use snapshot tests for machine output where stability matters.
- Use `t.TempDir()` for temp repos and synthetic fixtures.
- Keep extractor tests conservative: reward correctness over overreach.

---

## Third-Party Library Usage

If you are not completely sure how to use a third-party library, **search the latest official documentation** before coding against it.

For parsing and extraction:

- Prefer Go standard library parsing/AST support before adopting heavier tools.
- Avoid introducing out-of-process plugin systems or heavyweight static-analysis dependencies in the MVP.

---

<!-- goals-agent-instructions-v1 -->

## Goals Workflow Integration

This project uses goals-rust to preserve functional intent, append-only result
evidence, and evidence-backed fulfillment assessments across agent sessions.

`goals-rust` is the command-line provider. Examples below use `--output json`
because its versioned response envelopes, stable operation IDs, errors, and bounded
collections are the supported automation interface.

**Scope boundary:** Goals owns durable Goals, positive and negative intent,
acceptance criteria, native Goal relations, evidence history, applicability, and
derived fulfillment assessment.

`br` owns work requests, priority, assignment, dependencies, readiness, and closure.
`elements-rust` owns repository architecture and exact implementation-change
provenance. Goals must not infer either system's facts from paths, Git state, names,
or completion labels.

### What goals-rust provides

`goals-rust` maintains a local SQLite authority under `.goals/` and exposes
deterministic progressive queries for understanding intended behavior, constraints,
prior approaches, evidence, relationships, and remaining fulfillment gaps. It keeps
declared intent, observed evidence, applicability, and derived assessment separate;
later success never erases an unsuccessful, stale, corrected, invalidated, or
superseded attempt.

A typical agent workflow is:

1. Discover available operations with `goals-rust --output json capabilities`.
2. Orient with `query summary` or task-focused `query search`, then inspect a
   relevant Goal with `query detail` and `query gaps`.
3. Review its declared constraints, criteria, evidence ledger, prior approaches,
   and native relations before proposing or evaluating work.
4. Derive a current assessment with explicit context using `assess`; add
   `--persist` only when intentionally updating the rebuildable projection.
5. When authorized to record results, append canonical evidence with identified
   provenance. Use action-specific amendment commands instead of rewriting history.

Treat `.goals/goals.db` as the local authority. `.goals/goals.jsonl` is a canonical
interchange snapshot only after an explicit export. Do not hand-edit the database,
copy it without its live WAL state, overwrite interchange data without the required
explicit flag, or assume that a read command refreshes an external provider.

### Agent command quick reference

- Discover operations and schemas with `goals-rust --output json capabilities`,
  `schema list`, and `schema show <SCHEMA_ID>`.
- Orient progressively with `query summary`, `query search <TEXT>`, `query detail
  <GOAL_ID>`, and `query gaps <GOAL_ID>`.
- Inspect intent and history with `intent list`, `criterion list`, `evidence list`,
  `evidence show`, `query negative-intent`, and `query prior-approaches`.
- Inspect the native graph with `relation list`, `relation tree`, and `query
  relations`; Goals relations are not Bead dependencies or arbitrary cross-domain
  links.
- Derive fulfillment with `assess <GOAL_ID> --context-json <JSON>`. Assessment is
  read-only unless `--persist` is explicit, and omitted context remains unknown.
- Inspect recorded Elements contributions with `query element-changes`; request
  external observation only with the explicit `--resolve --project-id <PROJECT_ID>`
  pair or standalone `reference resolve`.
- Author Goals, intent, criteria, and relations with canonical JSON input and use
  `--dry-run` where supported before applying a mutation.
- Append observations with `evidence append`; preserve history with `evidence
  correct|invalidate|mark-stale|supersede` rather than changing an earlier record.
- Review interchange with `interchange validate` and dry-run `interchange import`.
  Export, `import --apply`, and rebuild are explicit writes and never invoke Git.
- Keep reads bounded with `--limit` and opaque `--continuation` cursors. Branch on
  `ok`, `operation`, `error.code`, and advertised capabilities, never human prose or
  the binary version.

<!-- end-goals-agent-instructions -->

<!-- elr-agent-instructions-v1 -->

---

## Elements Workflow Integration

`elr` is the installed command alias for `elements-rust`; both names invoke the same architecture engine. Examples below use `elements-rust` for portability.
Goals owns desired functionality, Elements owns reviewed architecture and structural facts, and Beads owns realization work.
Use `rg` or repository-native search to select an exact ID, path, or symbol before asking Elements for structure or impact:

```bash
elements-rust capabilities
elements-rust node <ID_OR_PATH>
elements-rust impact
elements-rust scaffold --repo .
```

`elements-rust capabilities` is the primary registry-derived discovery
surface. It emits bounded versioned JSON by default and advertises operation
IDs, input/output schemas, bounds, detail modes, and hidden deprecated
compatibility aliases. Do not pass Goals CLI flags such as `--output json` to
Elements; the Elements CLI is already JSON by default. The hidden
`--contract-version 1.0|6.0` options remain only for transition reads of the
legacy provider manifests.

Review packets use the primary `review-packet` command. Propose and show return
bounded concise projections; use an exact `--revision-handle` for `explain`,
`impact`, `diff`, `accept`, `reject`, `defer`, or `apply`. Canonical packet
evidence is expanded only by an explicit `explain --detail` selector.

Task-prose interpretation and cross-provider orientation belong to the agent or Rosetta; Elements answers deterministic structural questions about explicit anchors.
Rosetta reads Goals, Elements, and Beads without becoming their authority.
Treat `.elements/elements.scaffold.jsonl` as generated facts and `.elements/elements.registry.jsonl` as persistent identity; never hand-edit either file.

<!-- end-elr-agent-instructions -->

---
## Beads (br) — Dependency-Aware Issue Tracking

Beads provides a lightweight, dependency-aware issue database and CLI (`br` - beads_rust) for selecting "ready work," setting priorities, and tracking status.

**Important:** `br` is non-invasive—it NEVER runs git commands automatically. You must manually commit changes after `br sync --flush-only`.

### Bead-graph hygiene policy (added 2026-05-09 by `beads_rust-30ci`)

**Don't close beads with `Forced close due to cycle` or similar hedge text in the `close_reason`.** If a dependency cycle is in the way, resolve it first via:

- `br dep remove <issue> <depends-on>` — drop a single edge.
- `br update <issue> --parent ''` — clear a parent-child edge.
- Refactor the bead graph itself (split / merge / restructure).

Closing a bead under an unresolved cycle hides architectural debt and produces an audit-suspect close trail.

The doctor check `audit.suspect_close_reasons` (sibling bead `beads_rust-m3mi`) flags this pattern. The only legitimate close-under-cycle is when accompanied by the `audit-historical-cycle-close-<YYYY>-<MM>-<DD>` label, applied via:

```bash
br update <id> --add-label audit-historical-cycle-close-<DATE>
```

The label tells the doctor check + future audits that the closure has been triaged. Past triage decisions live in `docs/audit_forced_cycle_close_<DATE>.md`.


### Stale Claims and Reclaiming Abandoned Work

`br ready` excludes `in_progress` beads, so a crashed or abandoned session can
hide work indefinitely. Do not treat every old claim as free work. Reclaim only
after you have evidence from the bead metadata and coordination trail.

Use this rule of thumb:

- Agent swarm claim: stale candidate after two hours without an `updated_at`
  change, unless the human operator explicitly says the pane/session is dead.
- Human or unclear claim: stale candidate after one business day.
- Any claim with recent comments, or visible dirty work in the same files is not abandoned.

Before reclaiming, inspect:

```bash
br show <id> --json
br comments list <id> --json
br list --status in_progress --json
git status --short
```

When reclaiming, leave an audit comment first, then claim:

```bash
br comments add <id> --author "$AGENT_NAME" \
  --message "reclaim: previous in_progress claim appears abandoned; evidence: updated_at=<timestamp>, assignee=<name>, no active reservation or pane" \
  --json
br update <id> --claim --json
```
---

## Landing the Plane (Session Completion)

**When ending a work session**, you MUST complete ALL steps below. Work is NOT complete until `git push` succeeds.

**MANDATORY WORKFLOW:**

1. **File issues for remaining work** - Create beads for anything that still needs follow-up.
2. **Run quality gates** (if code changed) - Tests, vetting, builds, and formatting checks.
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
