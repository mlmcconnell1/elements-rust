# Current Elements lifecycle workflows

Status: current primary-CLI guide for Specification 6 architecture workflows.
Compatibility `intent`, `enrich`, robot, automation, and task-interpretation
surfaces are not part of these workflows.

This guide assumes `elements-rust`, `jq`, and `rg` are installed. Commands run
from the repository being managed unless a command supplies `--repo`.

## Authority map

The lifecycle has four deliberately separate views:

| Provider | Owns | Does not own |
| --- | --- | --- |
| Goals | desired behavior, positive and negative intent, criteria, evidence, applicability, and fulfillment assessment | repository structure, implementation scheduling, or change provenance |
| Elements | reviewed architecture assertions, observed structure and coverage, persistent structural identity, reconciliation, impact, and immutable Element-change provenance | task interpretation, Goal fulfillment, or Bead status |
| Beads | realization work, priority, assignment, dependencies, readiness, progress, and closure | desired behavior or architectural acceptance |
| Rosetta | read-only, cross-provider orientation | authority or mutation in any provider |

An agent or Rosetta interprets the work and selects an exact path, symbol,
Element ID, assertion ID, or witnessed change. Elements answers structural
questions about that anchor. A Bead can carry out a reviewed architecture
decision; it cannot silently create one. `realization_work_refs` in an
Elements assertion are breadcrumbs to Beads, not copied scheduling state.

The architecture model is open-world. An observed node or edge is not accepted
architecture merely because extraction found it, and the lack of a planned
assertion does not prohibit it. Conversely, no result may claim confirmed absence
without sufficiently current, complete coverage for the exact bounded scope and
relationship type being evaluated.

## Bootstrap and the strict assertion fixtures

Bootstrap is explicit and creates only canonical project metadata, an empty
native architecture stream, and an empty change ledger:

```bash
elements-rust init --project-id project:my-project
elements-rust scaffold --repo .
elements-rust scaffold --repo . --check
```

Use `init --generate-project-id` only when the caller intentionally wants a
new opaque identity and will retain the returned `project_id`. Never derive a
project identity from a path, directory name, or Git state.

The source distribution includes strict, parser-validated request fixtures for
each assertion target:

- [`node-proposal.json`](examples/elements-lifecycle/node-proposal.json)
- [`relationship-proposal.json`](examples/elements-lifecycle/relationship-proposal.json)
- [`placement-proposal.json`](examples/elements-lifecycle/placement-proposal.json)
- [`cardinality-proposal.json`](examples/elements-lifecycle/cardinality-proposal.json)

They use the illustrative identity `project:demo`. From an
`elements-rust` source checkout, validate the exact requests without writing:

```bash
for request in docs/examples/elements-lifecycle/*-proposal.json; do
  elements-rust plan --repo /tmp/elements-demo \
    --input "$request" --ephemeral >/dev/null
done
```

For a real project, copy a fixture and change its project, applicability,
identities, rationale, endpoints, and Bead references deliberately. Do not
weaken the strict shape or turn extracted candidates into declared intent.
Prefer a small assertion that states one reviewable architectural fact:

- `node` says whether one direct counterpart is unasserted, permitted, or
  required;
- `relationship` requires or prohibits one typed direct edge or bounded path;
- `placement` states direct containment or descendant-path placement;
- `cardinality` bounds one named relationship type or family in one direction.

Composition and membership remain open unless a reviewed cardinality assertion
uses `membership:"exhaustive"` for an exact bounded scope. Exhaustiveness for
one relationship type never closes the rest of the graph.

`plan` retains an exact digest-addressable mutation preview. `approve` records a
review decision over that digest, and `apply` applies only the accepted digest:

```bash
elements-rust plan \
  --input docs/examples/elements-lifecycle/node-proposal.json >plan.json
PLAN_DIGEST=$(jq -r '.plan_digest' plan.json)
elements-rust approve "$PLAN_DIGEST" --actor user:architect \
  --reason "reviewed the complete exact plan" \
  --decided-at 2026-07-30T12:04:00Z
elements-rust apply "$PLAN_DIGEST" --actor user:architect \
  --applied-at 2026-07-30T12:05:00Z
```

Applying a proposal retains a `proposed`, non-normative assertion. Assertion
acceptance is a second explicit transition, also reviewed through the same
digest-bound gate. The demo fixture binds its acceptance to the exact proposed
revision witness:

```bash
elements-rust plan \
  --input docs/examples/elements-lifecycle/accept-node.json >accept-plan.json
ACCEPT_DIGEST=$(jq -r '.plan_digest' accept-plan.json)
elements-rust approve "$ACCEPT_DIGEST" --actor user:architect \
  --reason "accept the witnessed assertion" \
  --decided-at 2026-07-30T12:11:00Z
elements-rust apply "$ACCEPT_DIGEST" --actor user:architect \
  --applied-at 2026-07-30T12:12:00Z
```

In a real workflow, construct the transition from the actual proposed
revision's `content_witness`; do not reuse the demo witness.

## 1. Greenfield development

Goals declares the desired behavior, negative intent, and acceptance criteria.
Elements records only the reviewed structural decisions needed to constrain
the new design. Beads schedules their realization after review. Rosetta may
show the Goal, accepted assertions, and ready Beads together, but changes none
of them.

```bash
elements-rust init --project-id project:new-service
elements-rust scaffold --repo .
rg -n "public_api|storage" src crates
elements-rust node src/lib.rs
elements-rust graph src/lib.rs
```

Start with conservative node assertions; add relationship, placement, or
cardinality assertions only when each is a real reviewed constraint. Use the
`plan`/`approve`/`apply` flow above, then create or update Beads for
realization. After implementation:

```bash
elements-rust scaffold --repo .
elements-rust reconcile
elements-rust impact
```

The initial scaffold is observation, not a source of desired behavior. It may
help reviewers choose exact endpoints, but it never auto-accepts those
endpoints as intent.

## 2. First-time, untracked brownfield feature addition

Goals owns what the new feature must and must not do. Elements first records
the existing repository as observation, preserving a distinct reviewed
architecture stream. Beads owns the feature work. Rosetta can orient across
the Goal, the brownfield observations, and that work without converting any
observation into a decision.

```bash
elements-rust init --project-id project:existing-service
elements-rust scaffold --repo .
rg -n "ExistingType|new_feature" src crates
elements-rust node path/from-the-search.rs
elements-rust graph path/from-the-search.rs
elements-rust impact
```

Review only the architectural facts the feature actually needs. A node
observed in the first scaffold remains unplanned until a strict proposal is
accepted. Unasserted brownfield detail is allowed; do not manufacture a
complete intended model from one extraction run. Refresh explicitly after the
feature, then reconcile:

```bash
elements-rust scaffold --repo .
elements-rust scaffold --repo . --check
elements-rust reconcile --explainable >reconcile.json
```

## 3. Transformative brownfield reuse

Goals owns the behavioral transformation and explicit negative intent, such as
"the old API must no longer be reachable." Elements owns reviewed reuse,
replacement, placement, prohibition, cardinality, and structural-identity
decisions. Beads schedules the transformation. Rosetta reads the old
observations, intended replacement, and work together without treating Bead
closure as structural evidence.

```bash
elements-rust scaffold --repo . --check
rg -n "OldApi|ReplacementApi" src crates
elements-rust node src/old_api.rs
elements-rust graph src/old_api.rs
elements-rust impact
```

Preserve stable Element identities through moves and renames via the persistent
registry. For deletion or supersession, retain before/after witnesses,
tombstones, prior identities, and replacement identities in Element-change
provenance. Never erase old architecture history; append an explicit
withdrawal, replacement, supersession, or prohibition decision.
An `action:"delete"` change keeps the deleted Element ID and its witnessed
before-state as a tombstone; it is not permission to remove retained history.

Removal requires a positive proof about an exact claim:

- behavioral prohibition belongs in Goals negative intent;
- structural prohibition belongs in an accepted Elements relationship
  assertion or an exact exhaustive cardinality bound;
- a missing result is conclusive only with current, sufficient coverage for
  that exact bounded scope.

Partial, stale, indeterminate, or absent coverage must remain unknown or
indeterminate. It must never be reported as confirmed removal.

## 4. Steady-state Elements-managed evolution

Goals declares the next behavioral increment. Elements already owns the
reviewed architecture, observations, identities, reconciliation, and prior
change records. Beads schedules realization. Rosetta supplies read-only
orientation over the current Goal, architecture gaps, and ready work.

```bash
elements-rust scaffold --repo . --check
rg -n "ExactSymbol" src crates
elements-rust node path/selected/by-search.rs
elements-rust graph path/selected/by-search.rs
elements-rust impact
elements-rust reconcile
```

If work discovers a material architecture choice not fixed by an accepted
assertion, pause that part, submit the smallest exact strict proposal, and use
`plan`/`approve`/`apply`. After realization, refresh observations explicitly
and record exact implementation provenance:

```bash
elements-rust scaffold --repo .
elements-rust reconcile --bundle /tmp/project-reconcile.bundle.json \
  >reconcile.json
elements-rust change append --input change.json --dry-run
elements-rust change append --input change.json >change-result.json
CHANGE_ID=$(jq -r '.change_id // .record.change_id' change-result.json)
elements-rust change inspect --id "$CHANGE_ID"
elements-rust change resolve
```

`change.json` is a strict `elements.change/3.0` record using exact observed
before/after witnesses and, when applicable, exact planned-assertion,
correspondence, reconciliation, and causal Bead anchors. See
[`change-ledger.md`](architecture/change-ledger.md) for the wire shape.
Elements records what changed; it does not close the Bead or assess the Goal.

## 5. Architecture-preserving maintenance and refactor

Goals owns any desired maintenance outcome and constraints. Elements proves
whether the witnessed edit preserves accepted architecture and records the
change; no architecture mutation is needed when no architectural decision
changes. Beads schedules the refactor. Rosetta may correlate all three records
without promoting routine code motion into new intent.

```bash
elements-rust scaffold --repo . --check
elements-rust impact
elements-rust scaffold --repo .
elements-rust reconcile --explainable >reconcile.json
BUNDLE_PATH=$(jq -r '.bundle.path' reconcile.json)
REVISION_ID=$(jq -r \
  '.items[] | select(.kind == "reconciliation_projection") |
   .value.record.revision_id' reconcile.json | head -n 1)
elements-rust explain "$REVISION_ID" --from "$BUNDLE_PATH"
```

Use current observations and impact to distinguish a move/rename from deletion
and recreation. Preserve registry identity and record both sides when both
exist. A refactor Bead and a green reconciliation do not replace an immutable
Element-change record.

## 6. CI and release verification

Goals owns release criteria. Elements emits typed structural and
reconciliation facts. Beads owns any remediation or release work. Rosetta may
summarize those facts read-only, but CI must implement its own explicit
consumer policy.

```bash
elements-rust scaffold --repo . --check
elements-rust reconcile >reconcile.json
jq -e '
  [.items[]
   | select(.kind == "reconciliation_projection")
   | {
       state: .value.record.state,
       hard_gate: .value.hard_gate
     }] as $results
  | all($results[];
      (.hard_gate | type == "boolean")
      and (.state | IN(
        "satisfied", "missing", "violated", "ambiguous",
        "indeterminate", "stale", "not_applicable", "superseded"
      )))
    and all($results[]; .hard_gate == false)
' reconcile.json
```

This example chooses to fail when any typed `hard_gate` is true and rejects
unknown state values. Another repository may adopt a different explicit
policy, such as separately rejecting `stale` or `indeterminate`. Consumers
must parse the typed fields; they must not scrape messages or infer policy from
process exit status. Elements does not persist commit/release policy and does
not implicitly change command exit semantics because a reconciliation finding
exists.

CI should normally use bare `reconcile`, which is write-free and does not
retain generated reconciliation revisions. `scaffold --check` verifies the
checked-in generated views without refreshing them.

## Explanation and retention

Bare `reconcile` composes retained architecture, the current regenerable
observation projection, and change provenance in memory. It does not refresh
observations, write a cache, or retain reconciliation revisions. A later
explanation therefore needs an explicitly created, explicitly selected
ephemeral bundle:

```bash
elements-rust reconcile --explainable >reconcile.json
BUNDLE_PATH=$(jq -r '.bundle.path' reconcile.json)
REVISION_ID=$(jq -r \
  '.items[] | select(.kind == "reconciliation_projection") |
   .value.record.revision_id' reconcile.json | head -n 1)
elements-rust explain "$REVISION_ID" --from "$BUNDLE_PATH"
```

For automation-controlled placement:

```bash
elements-rust reconcile --bundle /tmp/project-reconcile.bundle.json \
  >reconcile.json
elements-rust explain "$REVISION_ID" \
  --from /tmp/project-reconcile.bundle.json
```

`--explainable` creates a protected unique temporary file.
`--bundle <NEW_PATH>` exclusively creates the named absent file. Both forms are
self-contained, integrity-checked, non-canonical evidence. They are never
auto-discovered, merged into repository authority, promoted, automatically
deleted, or valid as durable Element-change reconciliation anchors. The caller
owns their data-lifecycle policy.

**Durable reconciliation retention is currently unavailable.** Do not present
ephemeral bundles as retained checkpoints or invent a repository checkpoint
path. Until the durable-checkpoint work lands, `explain <ID>` without `--from`
can explain only a reconciliation revision already present in explicitly
selected retained v6 authority.

## Historical references

[`planned-intent-workflow.md`](architecture/planned-intent-workflow.md) and
[`planned-intent-mvp.md`](architecture/planned-intent-mvp.md) retain v5
migration and recovery history. Their intent, robot, and migration examples
are compatibility-only; they are not alternatives to this primary workflow.

The executable scenario matrix, product gaps found during its first run, and
current repository dogfood measurements are retained in
[`elements-lifecycle-self-host-audit.md`](reviews/elements-lifecycle-self-host-audit.md).
