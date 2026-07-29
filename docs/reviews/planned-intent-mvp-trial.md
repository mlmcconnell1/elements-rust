# Planned architecture MVP external-project trial

Date: 2026-07-14

Historical note: this trial records the retired v5/robot command surface.
Its observations remain evidence, but the commands are not current usage;
native v6 architecture now uses the canonical `plan` and `reconcile` verbs.

## Project and scenario

The MVP was exercised against a newly created Rust project outside this
repository at `/tmp/elements-rust-intent-trial-20260714`. The plan was written
before the audit implementation and contained:

- a conceptual-only application component;
- an audit capability with no forced code mapping;
- expected `src/main.rs` and `src/audit.rs` files;
- an expected `emit` function using an exact semantic locator; and
- an expected import relationship from the entrypoint to the audit file.

The trial used the locally built `target/debug/elements-rust` binary and the
canonical `.elements/elements.intent.jsonl` and `.elements/elements.scaffold.jsonl` sidecars.

## Checkpoints

### Before implementation

Commands:

```bash
elements-rust scaffold --repo . --out .elements/elements.scaffold.jsonl
elements-rust intent validate --file .elements/elements.intent.jsonl
elements-rust .elements/elements.scaffold.jsonl --robot-plan --compact
elements-rust .elements/elements.scaffold.jsonl --robot-reconcile --compact
```

Validation accepted all six records. Reconciliation correctly reported the
future audit file and function as missing, kept both conceptual nodes
indeterminate/underspecified rather than missing, and kept the planned
relationship indeterminate while its target was unresolved. It did not report
unrelated brownfield-style observed nodes as unexpected.

The first entrypoint selector used only `path_globs:["src/main.rs"]`. Because
declaration elements inherit the same repository-relative path, it matched the
file and its `main` function and correctly produced an ambiguous cardinality
finding. Refining the selector with `kinds:["file"]` resolved it.

### After implementation

`src/audit.rs` and `emit` were added, and `main.rs` imported and called the
module. Intent records were refined through `intent upsert`, first with
`--dry-run` and then as an atomic mutation. The refreshed scaffold made both
files and the planned import relationship satisfied.

The function initially remained missing because exact semantic-locator
identity includes `package_path`, which the handwritten plan had omitted.
Refining the locator to include the scaffolded `package_path:"."` resolved the
function and produced a satisfied planned-hierarchy finding.

### Supersession

An atomic `intent import` batch retained `plan:audit` as `superseded`, added the
accepted replacement `plan:event-log` with `supersedes:["plan:audit"]`, and
reparented the detailed file plan. A dry run previewed one creation and three
updates; the applied import preserved record order and history. `intent view`
returned both the historical and replacement decisions. Reconciliation omitted
the superseded record from evaluation.

Final reconciliation summary:

```text
satisfied=5 missing=0 violated=0 unexpected=0 indeterminate=2
```

The two indeterminate findings were the intentionally underspecified
conceptual application and event-log capability. File, function, hierarchy,
and relationship claims were all satisfied.

## Assessment

The MVP is a go for dogfooding. It preserved intent independently of code,
allowed different specificity on different branches, showed useful missing
implementation before coding, converged after scaffolding, and retained design
history through supersession. Finding identities remained stable while states
changed.

The main friction was authoring deterministic mappings by hand:

- path selectors commonly need an explicit kind to avoid matching both a file
  and declarations located in that file;
- exact semantic locators must include every canonical identity field, such as
  package path; and
- `--mismatches-only` includes deliberate underspecification, which is useful
  for audit but noisy when looking only for actionable implementation gaps.

These are usability improvements rather than correctness blockers. Follow-up
Beads record them separately so the MVP contract does not expand during the
trial.
