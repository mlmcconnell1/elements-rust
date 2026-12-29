# Current Elements lifecycle workflows

Status: current primary-CLI guide for Specification 8 working-intent and
architecture workflows. Native correspondence is read-only resolution of the
working-intent view; retained v6/v7 assertion and planned-correspondence
lifecycles below are compatibility and recovery workflows.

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

## Current-view-first working intent

For new planning and comparison work, start with the current effective intent
view. Working and proposed intent are eligible for read-only correspondence
before any acceptance decision exists. Brownfield derivation, greenfield
authoring, reconciliation, and visualization use the same resolver; acceptance
is optional pinning and governance, not a bootstrap prerequisite.

Inspect the view without creating an intent or acceptance record:

```bash
elr intent view --working-intent --repo .
```

To derive editable as-built working intent, first prepare the strict request
for the selected source scope, then preview it. Add `--save` only when the
working overlay should be published. `source_scope.path_patterns` is an
intentional glob selector: a source element is included when any pattern
matches one of its repository-relative paths. The derivation also retains
each selected element's containment ancestors through the codebase root, even
when an ancestor's kind is absent from `include_element_kinds`, so the
selected graph keeps its ancestry. `max_elements` remains a hard ceiling of
4,096; use a narrower path pattern when a requested scope exceeds it.

```json
{
  "schema_version": "elements.as-built-working-derivation/1.0",
  "derivation_id": "derivation:current-source",
  "policy": {
    "policy_id": "policy:as-built",
    "policy_version": "policy:as-built:1",
    "source_scope": {
      "scope_id": "scope:production",
      "production_sources": "include",
      "tests": "exclude",
      "generated_code": "exclude",
      "third_party_code": "exclude",
      "unsupported_languages": "omit",
      "path_patterns": ["hhplab/sources/census/**"]
    }
  },
  "include_element_kinds": ["directory", "file", "package"],
  "max_elements": 4096
}
```

Save that payload as `working-derivation.json`, then run:

```bash
elr intent derive --repo . --input working-derivation.json
elr intent derive --repo . --input working-derivation.json --detail full --omission-limit 128
elr intent derive --repo . --input working-derivation.json --save
elr intent view --working-intent --repo .
```

Validate native `elements.intent-element/8.0` records without mutating any
authority. With no source option, `validate` reads the canonical
`.elements/elements.working-intent.jsonl`; `--file` selects another stream,
while `--input` and `--stdin` accept an object, array, or JSONL batch. Invalid
typed records produce deterministic JSON diagnostics and a non-zero status:

```bash
elr intent validate
elr intent validate --file proposed-working-intent.jsonl
elr intent validate --input one-intent-element.json
elr intent validate --stdin < proposed-working-intent.jsonl
```

This command uses the same element, whole-store, and effective-view validation
as `elr intent view --working-intent`. It does not silently fall back to the
legacy planned-intent record family.

Edit the canonical working overlay directly with native
`elements.intent-element/8.0` records. `upsert` accepts exactly one object.
The canonical `import` wire shape is an
`elements.working-intent.import.request/1.0` object with an `elements` array;
the direct CLI also accepts a bare object, array, or JSONL batch. Import
preserves unrelated records. Both commands default to
`.elements/elements.working-intent.jsonl` under `--repo`, validate the complete
prospective store, and support a write-free `--dry-run`:

```bash
elr intent upsert --repo . --input one-intent-element.json --dry-run
elr intent upsert --repo . --input one-intent-element.json
elr intent import --repo . --input intent-elements.jsonl --dry-run
elr intent import --repo . --stdin < intent-elements.jsonl
```

For authored intent, keep the architectural classification in `kind` and use
`observed_kind` when the claim has a direct source counterpart. For example,
this complete native record describes a Go package at `internal/apply`:

```json
{
  "schema_version": "elements.intent-element/8.0",
  "record_type": "intent_element",
  "intent_element_id": "intent:apply",
  "revision_id": "revision:apply:1",
  "lifecycle": "working",
  "project_id": "project:my-project",
  "kind": "semantic/package",
  "observed_kind": "package",
  "name": "apply",
  "repo_relative_path": "internal/apply",
  "language": "go",
  "scope": {},
  "tombstone": false,
  "content": {},
  "recorded_at": "2026-09-06T00:00:00Z"
}
```

Save it as `apply-intent.json` and use the native authoring and resolution
commands:

```bash
elr intent validate --input apply-intent.json
elr intent upsert --repo . --input apply-intent.json --dry-run
elr intent upsert --repo . --input apply-intent.json
elr correspondence resolve-batch --repo . --input observation-state.json
```

For that final command, `observation-state.json` can be a repository-current
request:

```json
{
  "applicability": {"project_id": "project:my-project"},
  "observation": {"source": "repository_current"},
  "page": {"limit": 32}
}
```

`observed_kind` is an explicit target constraint; `semantic/package` is never
converted to `package` by removing a prefix. A `semantic/subsystem` or
`semantic/application` claim may be an abstract grouping with no single
observed kind. If the architecture decision identifies a direct target, an
authored subsystem may use `observed_kind: "directory"` and an authored
application may use `observed_kind: "codebase"`; those are explicit choices,
not aliases. Otherwise use the intent hierarchy and containment evidence for a
multi-node concept. A grouping without a direct target remains unresolved and
does not imply aggregate fulfillment. Acceptance and pinning are optional and
do not change matching constraints.

The canonical import request is:

```json
{
  "schema_version": "elements.working-intent.import.request/1.0",
  "elements": [
    { "schema_version": "elements.intent-element/8.0", "record_type": "intent_element" }
  ]
}
```

The abbreviated element above shows the envelope only; each array item must be
a complete valid Specification 8 intent element. Applied mutations serialize
on the canonical working-intent store before reloading and merging, so distinct
concurrent writers cannot silently overwrite each other. Dry runs take no lock
and write no repository artifact.

Legacy `planned_element` and other pre-v8 records are rejected by these native
mutation commands; retained legacy authorities remain recovery-only.

Native correspondence has no authoring or approval subcommand. Author the
working-intent element with `intent upsert` or `intent import`, then inspect its
read-only result with `correspondence resolve` or `resolve-batch`. The
`correspondence` help and the capability registry intentionally advertise only
those native resolution operations. If a result is `unknown`, inspect the
result's candidate/finding and coverage state: an unmatched path, language,
kind, or selector can exclude a candidate, and partial observation coverage
cannot establish that the implementation is absent. Pinning and acceptance
are optional governance steps; neither changes matching constraints.

### Export intent for offline product review

Run `elr intent export` from the product repository. The first command exports
the effective working view. The second selects two example review targets and
includes the context they depend on. Substitute IDs from your own project.

```bash
elr intent export --repo . --out review.json
elr intent export --repo . --id intent:api --id intent:storage --out api-review.json
jq '{project_id, scope, view_witness, counts, complete, conflicts, unresolved_references}' review.json
```

Omit `--out` to write the same JSON to stdout. File destinations must be new
and outside `.elements`. For a specific view, pass the working-intent selector
as JSON with `--input PATH` or `--stdin`. For example, use
`{"scope":{"element_ids":["intent:api","intent:storage"]}}` to **restrict**
the view to those identities. Use `--id` to select targets **within** the
view and bring in additional context. Export follows continuations internally
and returns effective revisions only. Omit `page` and leave `include_history`
false. A changed view, unknown target or exceeded bound fails the command.
The selector limit is 4 MiB, the effective view limit is 4,096 elements and
the bundle limit is 8 MiB. Narrow the scope if the view exceeds those limits.

The `elements.intent-export/1.0` JSON object carries the following evidence.

| Fields | Interpretation |
| --- | --- |
| `project_id`, `scope`, `selector`, `view_witness` | Identify the selected view. Retain the witness when citing findings. |
| `counts` | Compare `total_elements` in the effective view with `targets` and `context` in the bundle. |
| `target_ids`, `context_ids` | Distinguish requested review subjects from supporting records. |
| `elements` | Full effective native records, including revision IDs, content and extensions. Each identity appears once. |
| `complete`, `conflicts`, `unresolved_references` | A conflict or unresolved reference sets `complete` to false. Completeness is relative to the selection. |

The project ID can be null when unknown or when the view spans projects.
To repeat a full export, run `jq '.selector' review.json | elr intent export --stdin`
in the same product repository. For a subset, repeat the original `--id`
flags as well. A live selector follows the current view, so compare
`view_witness` values before treating two reviews as equivalent.

Context follows `parent_id` and the explicit array of ID strings in
`content.intent_references` transitively within scope. A cycle adds each
identity once. A reference outside the view appears in `unresolved_references`
with `from_id` and `reference_id`. Prose, observed code IDs and file paths
do not imply intent references. Export creates no pin or acceptance and
includes no source tree.
Review the native content and extensions for sensitive details before sharing.

**Example handoff.** Give the reviewer `review.json` and a separate product
specification. Suppose R1 requires operators to export invoices as CSV and R2
requires every export to be audited. Ask the reviewer to cite the spec clause,
intent ID, revision and supporting content for each finding.

| Requirement | Example finding |
| --- | --- |
| R1 | Covered by `intent:invoices`, revision `rev:3`, whose content explicitly requires operator CSV export. |
| R2 | Gap in the reviewed intent if the full relevant view contains no audit requirement. If the audit subsystem was excluded, mark coverage unknown. |

An offline reviewer can make both assessments using only those two files.
As-built records document observed structure. A file named `audit.rs` alone
cannot establish a requirement or demonstrate that every export is logged.
Verify runtime behavior separately.

### Semantic and observed kinds

The [Specification 8 kind contract](architecture/specification-8-working-intent-correspondence.md#31-intent-element)
keeps path, language, selector, and observed-kind constraints conjunctive.
When `observed_kind` is omitted, the resolver uses `kind` unchanged. Generated
native node correspondences use cardinality `one`; this authoring path does
not express a one-to-many counterpart. A hierarchy of separately authored
child intentions can represent the constituent claims without inventing an
aggregate match for the parent.

When no eligible observation has the requested implicit semantic kind, the
resolver emits `correspondence.unmapped_semantic_kind` with an authoring hint.
This bounded diagnostic leaves the finding and coverage unchanged: incomplete
coverage retains `unknown`, while complete coverage can establish absence.
A custom semantic kind that equals an observed kind needs no override. A
different path or language alone does not produce an unmapped-kind hint.

For agentenv's `intent:apply`, retain `kind: "semantic/package"`, the stable
intent identity, parent, purpose, and constraints; add `observed_kind: "package"`
in a new working revision and submit the complete record through
`intent validate` and `intent upsert`. Its `internal/apply` path and `go`
language then select the implementing package. Apply the same approach to the
other package intentions only after checking their observed counterparts.
The application and five subsystem intentions need individual choices of
observed anchors; changing every `semantic/*` prefix cannot establish those
architectural decisions. No acceptance or legacy correspondence is needed.

The default derive response is a compact summary with exact source and plan
witnesses plus selected/omitted counts by kind and reason. `--detail full`
returns selected records and at most `--omission-limit` individual omissions;
it never silently truncates the selected prospective intent. Narrow the
explicit kind/scope policy or raise `max_elements` up to the advertised hard
protocol ceiling when a repository exceeds the default bound.

The source observation records carry explicit production, test, generated,
third-party, and unsupported-language classification. Derivation also treats a
`testdata` path segment as test scope and classifies a package from its complete
descendant-file population when every such file is nonproduction. The
production derivation therefore matches the structural production selection,
with the required codebase root as the one intentional addition. Derived
working records retain both raw and effective classifications, a non-empty
selection reason, the complete derivation policy, and the source snapshot, so
the saved selection remains reproducible and auditable.

Resolve or reconcile the selected working view with an explicit observation
state. The following complete empty state is a runnable greenfield example;
replace `elements` with the observed records for a brownfield or partial
scope:

```json
{
  "applicability": {"project_id": "project:my-project"},
  "observed": {
    "elements": [],
    "coverage": "complete",
    "greenfield": true
  },
  "page": {"limit": 32}
}
```

```bash
elr correspondence resolve-batch --repo . --input working-state.json
elr reconcile --working-intent --repo . --input working-state.json
```

Read-only view, resolution, reconciliation, derivation preview, and scaffold
refresh never silently accept intent. If reproducibility is needed, pin the
current view explicitly; accept that pin only when a governance decision is
required:

```json
{
  "view": {},
  "provenance": {
    "actor": "user:example-reviewer",
    "pinned_at": "2026-08-19T00:00:00Z"
  }
}
```

Save that payload as `pin-current-view.json`. Pinning returns the exact
`pin_id` and `view_witness`; construct the acceptance request from that receipt
instead of copying either value by hand:

```bash
elr intent pin --repo . --input pin-current-view.json >pin-receipt.json
jq '{
  pin_id,
  expected_view_witness: .view_witness,
  profile: "lightweight",
  actor: "user:example-reviewer",
  decided_at: "2026-08-19T00:05:00Z",
  rationale: "reviewed the exact pinned working-intent view"
}' pin-receipt.json >accept-exact-pin.json
elr intent accept --repo . --input accept-exact-pin.json
```

The Specification 7.2 as-built bootstrap path remains available as an optional
reviewed import for teams that require accepted historical authority. It is
not required for useful brownfield correspondence, greenfield progression,
working edits, virtual-root visualization, or reconciliation. See the
[Specification 8 conformance evidence](reviews/specification-8-conformance.md)
for the scenario and requirement-level test map.

## Planned-assertion identity and lifecycle policy

`assertion_id` is the stable identity of one architectural claim. Each retained
revision has a distinct immutable `id` and a contiguous numeric `revision`.
Revisioning preserves the claim's history; it does not reopen a terminal claim.
`revise` appends a new immutable revision under the same proposed or deferred
stable identity and leaves the claim proposed. `replace` transitions the old
claim to terminal `withdrawn` and names a separately created replacement stable
identity. `supersede` transitions an accepted claim to terminal `superseded`
and likewise names a separate replacement identity. A genuinely new claim gets
a new `assertion_id` and begins at revision 1; it is not another revision of the
retired claim.

The complete six-state/eight-command matrix is generated from the canonical
policy and is included in `elr capabilities` as the versioned
`lifecycle_policy` projection. Its 48 entries are the source of truth for
authoring and retained-history validation. Newly authored transaction effect
names describe only v2 storage effects: `append_new` stores revision 1 for a new
stable identity, `append_revision` stores the next revision of an existing
identity, and `attach_basis` adds separate immutable as-built provenance without
adding a v6 record. They are not lifecycle commands and do not imply `replace`
or `supersede` semantics, nor permission to rewrite an earlier immutable
revision.

## Bootstrap and the strict assertion fixtures

Bootstrap is explicit and creates canonical project metadata, an empty native
architecture stream, an empty change ledger, and `.elements/.gitignore`. The
ignore policy covers the rebuildable structural SQLite cache and sidecars,
snapshot storage, and local coordination locks. It leaves project identity,
architecture records, persistent identity, and change history trackable. An
existing `.elements/.gitignore` is preserved, as is the repository-root
`.gitignore`. During first-time bootstrap, an interrupted ignore-file write is
resumed from private staging. When adding the file to an already initialized
project, an existing regular file is preserved on retry, including a partial
file left by an interrupted write, so user policy is never guessed at or
rewritten:

```bash
elr init
elr scaffold --repo .
elements-rust scaffold --repo . --check
```

By default, `init` uses the target repository folder name as its project ID;
`--repo PATH` selects the folder used for that default. Folder names are not
globally unique, so use `--project-id ID` to distinguish same-named projects
or whenever a specific identity is required. A plain retry reads and retains
the identity from valid existing metadata, including after a directory move or
rename. Use `init --generate-project-id` only when intentionally requesting a
new opaque identity, and retain the returned `project_id`.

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
  elr plan --repo /tmp/elements-demo \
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
elr plan \
  --input docs/examples/elements-lifecycle/node-proposal.json >plan.json
PLAN_DIGEST=$(jq -r '.plan_digest' plan.json)
elr approve "$PLAN_DIGEST" --actor user:architect \
  --reason "reviewed the complete exact plan" \
  --decided-at 2026-07-30T12:04:00Z
elr apply "$PLAN_DIGEST" --actor user:architect \
  --applied-at 2026-07-30T12:05:00Z
```

For the common node case, the CLI can construct the same canonical request:

```bash
elements-rust plan --node-id assertion:api \
  --node-name API --project-id project:service \
  --actor user:architect --recorded-at 2026-07-30T12:04:00Z \
  --ephemeral
elements-rust plan --node-id assertion:api \
  --node-name API --project-id project:service \
  --actor user:architect --recorded-at 2026-07-30T12:04:00Z \
  --emit-request
```

`--emit-request` is write-free and prints the exact request accepted by the
strict planner. Use `--recorded-at` when comparing digests; if omitted, the
builder uses the current canonical UTC second. Complex proposals and all
transitions continue to use `--input` or `--stdin`.

For one proposed v6 placement between already planned nodes,
`intent-addition-plan` has an equivalent direct builder. It uses
planned-element endpoints, defaults to direct containment, and emits the same
canonical request accepted by `--input`:

```bash
elements-rust intent-addition-plan \
  --placement-id assertion:system-service-placement \
  --placement-ancestor-id plan:system \
  --placement-descendant-id plan:service \
  --project-id project:service --actor user:architect \
  --recorded-at 2026-07-30T12:04:00Z --emit-request

# Allow package levels between the two endpoints instead.
elements-rust intent-addition-plan \
  --placement-id assertion:system-service-placement \
  --placement-ancestor-id plan:system \
  --placement-descendant-id plan:service \
  --placement-match descendant-path \
  --project-id project:service --actor user:architect \
  --recorded-at 2026-07-30T12:04:00Z
```

The builder defaults its composition type to
`elements.core/semantic_member_of`; repeat `--placement-composition-type-id`
when the placement can use multiple explicit composition types. Use canonical
JSON input for path intermediate-kind constraints, a composition family, or a
multi-assertion graph.

To discover candidate direct placements from current reviewed
planned-to-observed correspondences and current scaffold `source_contains`
facts in retained v6/v7 authorities, use the compatibility advisory planner:

```bash
elements-rust correspondence containment-plan --repo . --limit 32
```

This recovery-only route does not consume native Specification 8 working-intent
results. Its candidates are never normative intent and it never writes, synchronizes,
or applies anything. Each result carries the exact correspondence and observed
containment witnesses. Stale, ambiguous, unmapped, or already-asserted cases
are excluded and counted. Review a candidate, then copy its `target` into a
canonical `intent-addition-plan` request for the normal review gate.

Agents can discover the strict request contract and parser-validated examples
without reading source or submitting an intentionally invalid request:

```bash
elements-rust capabilities --repo .         # recipe-first concise summaries
elements-rust capabilities --detail targeted --operation architecture.mutation.plan
                                             # one exact contract and bounds
elements-rust capabilities --detail expert --operation architecture.mutation.plan
                                             # contract plus node, relationship,
                                             # placement, cardinality, and transition examples
```

The expert capability response identifies the canonical
`elements.architecture.mutation-plan.request/1.0` schema, its bounded examples,
and the existing `plan --input`/`plan --stdin` route. Every example is decoded
by the same production request type used by `plan`; capability discovery is
read-only and does not retain a plan.

Native architecture queries are also available directly to agents; they read
the canonical v6 authorities without requiring JSONL extraction:

```bash
elements-rust plan list --repo . --lifecycle accepted --limit 32
elements-rust plan show assertion:api --repo .
elements-rust intent-withdrawal-candidates --repo . --lifecycle accepted --limit 32
elements-rust query observation-coverage --repo . --states complete --limit 32
elements-rust query reconciliation --repo . --states violated --limit 32
```

These routes return typed bounded responses, exact raw-record witnesses where
applicable, and opaque continuations. A continuation is valid only with the
same authority snapshot, focus, filters, applicability, and effective page
size; a changed authority or request is reported as stale instead of silently
skipping or duplicating rows. Query enum filters are rejected when invalid.
Reconciliation rows include derived `snapshot_state` and
`applicability_state` fields for conservative current/stale review.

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
elr init --project-id project:new-service
elr scaffold --repo .
rg -n "public_api|storage" src crates
elr node src/lib.rs
elr graph src/lib.rs
```

Start with conservative node assertions; add relationship, placement, or
cardinality assertions only when each is a real reviewed constraint. Use the
`plan`/`approve`/`apply` flow above, then create or update Beads for
realization. After implementation:

Convenience gate commands can resolve the accountable actor from explicit
attribution configuration while retaining `--actor` and timestamp overrides
for fixtures. See [architecture mutation attribution](architecture/attribution.md)
for precedence, strict-request behavior, and controlled-time policy.

```bash
elements-rust scaffold --repo .
elr reconcile
elr impact
```

The initial scaffold is observation, not a source of desired behavior. It may
help reviewers choose exact endpoints, but it never auto-accepts those
endpoints as intent.

The scaffold also emits deterministic directory Elements for observed source
paths and primary physical containment from the codebase through directories,
package roots, and files. Directory identity is the exact normalized
repository-relative path, not a move heuristic. Empty directories, ignored
paths, unsupported files, and structure outside the extractor's current
coverage may be absent; that partial coverage is open-world context, not proof
that the directory does not exist. A directory observation never becomes an
architecture assertion, Goal result, or Bead completion signal without the
corresponding authority's explicit record.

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
elr scaffold --repo .
elr reconcile --retain >checkpoint-receipt.json
elr change append --input change.json --dry-run
elr change append --input change.json >change-result.json
CHANGE_ID=$(jq -r '.change_id // .record.change_id' change-result.json)
elr change inspect --id "$CHANGE_ID"
elr change resolve
```

`change.json` is a strict `elements.change/3.0` record using exact observed
before/after witnesses and, when applicable, exact planned-assertion,
correspondence, durable reconciliation, and causal Bead anchors. Select the
retained reconciliation identity, revision, and witness from
`checkpoint-receipt.json` as described in the durable Element-change workflow
below. See
[`change-ledger.md`](architecture/change-ledger.md) for the wire shape.
Elements records what changed; it does not close the Bead or assess the Goal.

### Atomic acceptance of one bounded assertion set

Use batch acceptance only when several current `proposed` revisions are one
human architecture decision and exposing an accepted subset would be
incorrect. The batch is limited to 32 items. Each selection in
`seven-acceptances.json` contains `assertion_id`, its exact current
`revision_id` and `content_witness`, plus the attribution for the generated
accepted revision and its attributable `review`. For the HHP-Lab case the
array contains exactly these seven stable IDs:

```json
{
  "selections": [
    {"assertion_id":"assertion:hhp:api","revision_id":"assertion-revision:hhp:api:1","content_witness":"sha256:<64-hex>","attribution":{"revision_id":"assertion-revision:hhp:api:2","recorded_at":"2026-08-01T23:30:00Z","provenance":{"kind":"declared","actor":"user:reviewer"}},"review":{"actor":"user:reviewer","authority_witness":"sha256:<64-hex>","rationale":"Accept HHP-Lab architecture slice"}},
    {"assertion_id":"assertion:hhp:auth","revision_id":"assertion-revision:hhp:auth:1","content_witness":"sha256:<64-hex>","attribution":{"revision_id":"assertion-revision:hhp:auth:2","recorded_at":"2026-08-01T23:30:01Z","provenance":{"kind":"declared","actor":"user:reviewer"}},"review":{"actor":"user:reviewer","authority_witness":"sha256:<64-hex>","rationale":"Accept HHP-Lab architecture slice"}},
    {"assertion_id":"assertion:hhp:data","revision_id":"assertion-revision:hhp:data:1","content_witness":"sha256:<64-hex>","attribution":{"revision_id":"assertion-revision:hhp:data:2","recorded_at":"2026-08-01T23:30:02Z","provenance":{"kind":"declared","actor":"user:reviewer"}},"review":{"actor":"user:reviewer","authority_witness":"sha256:<64-hex>","rationale":"Accept HHP-Lab architecture slice"}},
    {"assertion_id":"assertion:hhp:events","revision_id":"assertion-revision:hhp:events:1","content_witness":"sha256:<64-hex>","attribution":{"revision_id":"assertion-revision:hhp:events:2","recorded_at":"2026-08-01T23:30:03Z","provenance":{"kind":"declared","actor":"user:reviewer"}},"review":{"actor":"user:reviewer","authority_witness":"sha256:<64-hex>","rationale":"Accept HHP-Lab architecture slice"}},
    {"assertion_id":"assertion:hhp:jobs","revision_id":"assertion-revision:hhp:jobs:1","content_witness":"sha256:<64-hex>","attribution":{"revision_id":"assertion-revision:hhp:jobs:2","recorded_at":"2026-08-01T23:30:04Z","provenance":{"kind":"declared","actor":"user:reviewer"}},"review":{"actor":"user:reviewer","authority_witness":"sha256:<64-hex>","rationale":"Accept HHP-Lab architecture slice"}},
    {"assertion_id":"assertion:hhp:storage","revision_id":"assertion-revision:hhp:storage:1","content_witness":"sha256:<64-hex>","attribution":{"revision_id":"assertion-revision:hhp:storage:2","recorded_at":"2026-08-01T23:30:05Z","provenance":{"kind":"declared","actor":"user:reviewer"}},"review":{"actor":"user:reviewer","authority_witness":"sha256:<64-hex>","rationale":"Accept HHP-Lab architecture slice"}},
    {"assertion_id":"assertion:hhp:web","revision_id":"assertion-revision:hhp:web:1","content_witness":"sha256:<64-hex>","attribution":{"revision_id":"assertion-revision:hhp:web:2","recorded_at":"2026-08-01T23:30:06Z","provenance":{"kind":"declared","actor":"user:reviewer"}},"review":{"actor":"user:reviewer","authority_witness":"sha256:<64-hex>","rationale":"Accept HHP-Lab architecture slice"}}
  ]
}
```

Replace the witness placeholders with current values, then retain, decide,
and apply the one digest:

```bash
elements-rust batch-plan --input seven-acceptances.json --repo . >batch-plan.json
PLAN_DIGEST=$(jq -r '.plan_digest' batch-plan.json)
elements-rust batch-approve "$PLAN_DIGEST" --actor user:reviewer \
  --reason 'accept the complete HHP-Lab slice' --decided-at 2026-08-01T23:31:00Z --repo .
elements-rust batch-apply "$PLAN_DIGEST" --actor user:reviewer \
  --applied-at 2026-08-01T23:32:00Z --repo .
```

The plan and append order are assertion-ID order regardless of input order.
Any stale, missing, duplicate, non-proposed, or altered item rejects the whole
batch before the canonical stream changes.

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
elr reconcile --explainable >reconcile.json
BUNDLE_PATH=$(jq -r '.bundle.path' reconcile.json)
REVISION_ID=$(jq -r \
  '.items[] | select(.kind == "reconciliation_projection") |
   .value.record.revision_id' reconcile.json | head -n 1)
elr explain "$REVISION_ID" --from "$BUNDLE_PATH"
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
checked-in generated views without refreshing them. If a repository's
externally defined release process requires an immutable Elements snapshot,
retain it only after that consumer has applied its own release policy; the
checkpoint records architecture evidence and does not authorize a release.

## Explanation and retention

Routine reconciliation remains ephemeral. Bare `reconcile` composes retained
architecture, the current regenerable observation projection, and change
provenance in memory. It does not refresh observations, write a cache, or
retain reconciliation revisions. When only an immediate or automation-local
explanation is needed, create and explicitly select an ephemeral bundle:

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
elr reconcile --bundle /tmp/project-reconcile.bundle.json \
  >reconcile.json
elements-rust explain "$REVISION_ID" \
  --from /tmp/project-reconcile.bundle.json
```

`--explainable` creates a protected unique temporary file.
`--bundle <NEW_PATH>` exclusively creates the named absent file. Both forms are
self-contained, integrity-checked, non-canonical evidence. They are not
auto-discovered, merged into repository authority, or automatically deleted.
By themselves they are not valid as durable Element-change reconciliation
anchors. An operator can explicitly promote one exact validated bundle with
`elements-rust reconcile --retain --from <BUNDLE>`. The caller owns
ephemeral-bundle lifecycle policy.

Durable retention is always explicit. `reconcile --retain` validates one
complete evidence closure and atomically appends it to canonical
`.elements/elements.reconciliation-checkpoints.jsonl`. An exact retry returns
the existing retained receipt instead of duplicating the run. Automation that
already holds a checkpoint-source witness may additionally supply
`--expected-checkpoint-source-witness` for compare-and-set protection.

```bash
elr reconcile --retain >checkpoint-receipt.json
elr checkpoint list
elements-rust checkpoint list --records
RETAINED_REVISION_ID=$(jq -r \
  '.reconciliation_mappings[0].retained_revision_id' checkpoint-receipt.json)
elements-rust explain "$RETAINED_REVISION_ID"
```

`checkpoint list` discovers bounded run summaries from retained authority;
`--records` returns separately pageable exact reconciliation rows. Default
`explain <ID>` selects only canonical retained checkpoint authority.
`explain <ID> --from <BUNDLE>` instead selects only that one ephemeral bundle.
The two authorities are never merged.

### Durable baseline checkpoint workflow

Use a baseline checkpoint when adopting Elements or establishing an explicitly
reviewed architectural starting point. Refresh observations deliberately,
verify the generated projection, then retain the exact baseline run:

```bash
elements-rust scaffold --repo .
elements-rust scaffold --repo . --check
elements-rust reconcile --retain >baseline-checkpoint.json
BASELINE_ID=$(jq -r '.checkpoint_revision_id' baseline-checkpoint.json)
elements-rust checkpoint list --checkpoint-revision-id "$BASELINE_ID"
```

The baseline records what Elements evaluated at that instant. It does not
convert observed structure into accepted architecture.

### Durable architectural milestone checkpoint workflow

After reviewed assertions have passed `plan`/`approve`/`apply` and their
realization has been observed, retain a milestone so its complete
reconciliation closure remains explainable independently of later repository
state:

```bash
elements-rust scaffold --repo .
elements-rust reconcile --retain >milestone-checkpoint.json
MILESTONE_REVISION_ID=$(jq -r \
  '.reconciliation_mappings[0].retained_revision_id' \
  milestone-checkpoint.json)
elements-rust explain "$MILESTONE_REVISION_ID"
```

The checkpoint records the result of reviewed architecture evaluation; it does
not create or accept an architectural assertion.

### Durable release checkpoint workflow

Keep routine CI write-free. First evaluate typed results under the repository's
own release policy, as in the CI example above. Only if that external process
requires an immutable Elements record, retain the reviewed release candidate:

```bash
elements-rust scaffold --repo . --check
elements-rust reconcile \
  --bundle /secure/review/release-candidate.bundle.json \
  >release-review.json
# The release consumer evaluates typed states and hard_gate here.
elements-rust reconcile --retain \
  --from /secure/review/release-candidate.bundle.json \
  >release-checkpoint.json
elements-rust checkpoint list \
  --checkpoint-revision-id \
  "$(jq -r '.checkpoint_revision_id' release-checkpoint.json)"
```

The retained result is release evidence input, not a release decision, tag, or
authorization.

### Durable migration checkpoint workflow

Bracket an authorized architecture or data migration with exact pre- and
post-migration checkpoints. An offline pre-migration bundle may be reviewed
before its exact promotion:

```bash
elements-rust reconcile --bundle /secure/review/pre-migration.bundle.json
elements-rust reconcile --retain \
  --from /secure/review/pre-migration.bundle.json \
  >pre-migration-checkpoint.json
# Run the separately authorized migration, then refresh observations.
elements-rust scaffold --repo .
elements-rust reconcile --retain >post-migration-checkpoint.json
elements-rust checkpoint list --limit 32
```

Promotion preserves the exact selected bundle and never merges it with current
authority. The checkpoints document architectural evidence before and after
the migration; they do not authorize the migration or declare it successful.

### Durable Element-change checkpoint workflow

An `elements.change/3.0` `reconciliation_anchors` entry must cite durable
retained authority, never an ephemeral bundle revision. Retain the run first
and take the stable identity, exact revision, and exact witness from its
promotion mapping:

```bash
elements-rust reconcile --retain >change-checkpoint.json
RECONCILIATION_ID=$(jq -r \
  '.reconciliation_mappings[0].retained_reconciliation_id' \
  change-checkpoint.json)
RECONCILIATION_REVISION_ID=$(jq -r \
  '.reconciliation_mappings[0].retained_revision_id' \
  change-checkpoint.json)
RECONCILIATION_WITNESS=$(jq -r \
  '.reconciliation_mappings[0].retained_content_witness' \
  change-checkpoint.json)
# Put that exact triple in change.json.reconciliation_anchors.
elements-rust change append --input change.json --dry-run
elements-rust change append --input change.json
```

The change must still contain its exact observed before/after evidence and any
other applicable anchors. A retained reconciliation is analysis provenance,
not proof that implementation work occurred.

Retaining any baseline, milestone, release, migration, or Element-change
checkpoint establishes only immutable Elements architecture evidence.
It does not establish Goal fulfillment.
It does not establish Bead completion.
It does not define or authorize release policy.

## Compatibility: review retained planned-to-observed correspondence

The commands in this section are retained compatibility and recovery routes.
They are not the native Specification 8 authoring workflow, and their v6/v7
records are never loaded into native working-intent resolution. The installed
primary CLI intentionally exposes only `correspondence resolve` and
`correspondence resolve-batch` for native correspondence. Use
`elr capabilities --detail expert` to inspect the explicit compatibility
registry when recovering old authorities; do not enable or author a legacy
record to repair a native kind or path mismatch.

Accepted native-v6 assertions do not acquire source counterparts from names,
layer annotations, or structural similarity. When reconciliation reports
`endpoint.no_current_counterpart`, inspect bounded candidates without selecting
one:

```bash
elements-rust correspondence candidates assertion:application \
  --repo . --query recipe --limit 20
```

Candidate output is advisory and requires human review. Author one complete
`elements.correspondence/2.0` record with exact assertion, observation,
snapshot, applicability, analyzer, provenance, and witness inputs, then use the
separate digest-bound steps:

```bash
elements-rust correspondence plan --repo . --input correspondence.json >plan.json
PLAN_DIGEST=$(jq -r '.plan.plan_digest' plan.json)
elements-rust correspondence approve "$PLAN_DIGEST" --repo . \
  --actor user:architect --decision accept --reason 'reviewed exact counterpart' \
  --decided-at 2026-08-02T06:00:00Z
elements-rust correspondence apply "$PLAN_DIGEST" --repo . \
  --actor user:architect --applied-at 2026-08-02T06:01:00Z
elements-rust reconcile --repo .
```

`plan --ephemeral` is write-free. Approval does not mutate architecture. Apply
rechecks the exact authority witness under repository-local locks and appends
the reviewed correspondence or rejects stale state. Ambiguous and no-match
records may retain honest evidence, but never fabricate a primary counterpart.

### Mutation receipt byte counts and locks

For every mutation receipt and apply response, `byte_count` is the total byte
length of the authoritative stream after the successful application (or exact
recovered retry). It is not the number of bytes appended by that operation;
use the before/after content witnesses and the retained record for exact
append provenance. Repository-local mutation locks are persistent
process-coordination files named `*.lock`; they are intentionally ignored by
Git, including when a caller selects a configurable authority path.

`enrich reconciliation` is the compatibility enrichment evaluator. If native
`.elements/elements.v6.jsonl` exists without legacy `elements.intent.jsonl`, it
returns `native_v6_intent_loaded` and directs the caller to primary `reconcile`
instead of claiming no intent was loaded.

### Explicit doctor repair for invalid retained transactions

Ordinary `elr doctor` is always read-only. It assigns every finding a stable
`finding_id`; `elr capabilities` advertises the separately registered fixers,
their addressed finding codes, write scopes, schemas, and required apply
options. The first fixer handles a terminal planned assertion that was later
reopened by an already-applied intent-set transaction:

Cross-operation checks are selected explicitly with `elr doctor --deep`. They
compare production scope selection, canonical hierarchy identity and primary
parents, progressive projection conservation, and reconciliation root/count
accounting. Deep mode remains read-only and deterministic, but it loads both
the structural model and observation-derived intent projection; its input is
bounded by the Specification 8 maximum of 4,096 selected intent elements.
Finding evidence retains at most eight missing and eight extra identity
examples per set and reports exact total and omitted counts. Ordinary doctor
does not pay this additional model/projection cost. Both modes use the same
bounded, offset-continuable finding report:

```bash
elr doctor --repo . --deep >deep-doctor.json
```

```bash
elr doctor --repo . >doctor.json
FINDING_ID=$(jq -r '.findings[] |
  select(.code == "planned_assertion.terminal_reopened") | .finding_id' doctor.json)

# Read-only: resolve exact transaction provenance and preview every effect.
elr doctor repair --repo . --finding-id "$FINDING_ID" >repair-plan.json
PLAN_WITNESS=$(jq -r '.plan.plan_witness' repair-plan.json)

# Mutating: explicit authorization bound to that unchanged plan.
elr doctor repair --repo . --finding-id "$FINDING_ID" --apply \
  --plan-witness "$PLAN_WITNESS" --actor user:architect \
  --reason 'remove an invalid retained transaction' \
  --applied-at 2026-08-14T20:03:00Z
```

The repair unit is the complete provenance-bound transaction, not a
repository-specific assertion or a hand-selected JSONL line. The plan locates
the unique accepted plan and receipt that introduced the current malformed
revision, binds every relevant authority by byte witness, and enumerates the
authority, assertion-basis, and immutable-ledger effects. This makes the same
fixer applicable to any stable assertion identity and to transactions with
multiple affected records.

The shared transaction provenance reader also recognizes witnessed v1 ledger
records whose historical storage effects were named `append`, `replace`,
`retire`, `supersede`, or `clear`. It verifies their original plan, decision,
and receipt witnesses and exact append manifests, then normalizes their storage
effects only in memory. This permits retention, lookup, audit, decision, normal
application, and doctor recovery over mixed v1/v2 history without rewriting
the ledger. New plans and appended ledger records continue to require the v2
`append_new`/`append_revision`/`attach_basis` vocabulary; legacy names are never
accepted as aliases in v2 input.

Repair deliberately uses a witnessed rewrite of the invalid transaction's
authority and basis appends. A normal invalidation record would leave those
records in the retained-history validator and would not make the authority
healthy. The transaction ledger is never rewritten: it remains the historical
proof of what occurred. Before mutation, apply rechecks the plan under the
authority locks. It then preserves verbatim copies of all bound sources and an
authorization manifest under the plan-witness-named
`.elements/doctor-repair-*` directory, performs atomic source replacements,
and reruns full doctor, retained assertion/correspondence, assertion-basis,
transaction-ledger, registry, scaffold, and content-witness validation. Any
failure restores the exact pre-run bytes; a changed or ambiguous source is a
refusal. Reapplying an already committed plan returns `already_applied`.

### Compatibility: supersede correspondence after an observation refresh

This retained v6/v7 workflow is for legacy recovery. Native Specification 8
resolution reads the selected current observations directly and does not need
a legacy supersession record.

When the same stable observed Element has a refreshed snapshot or state
witness, retain a replacement correspondence revision through the reviewed
supersession workflow. Select the exact current correspondence revision and
copy its stable observed Element identity into the replacement's `supersedes`
anchor, including the predecessor content, snapshot, and observed-state
witnesses. The replacement must carry the refreshed snapshot and observed-state
witnesses from the current observation stream.

```bash
elements-rust correspondence supersede --repo . \
  --input correspondence-replacement.json >supersession-plan.json
PLAN_DIGEST=$(jq -r '.plan.plan_digest' supersession-plan.json)
elements-rust correspondence approve "$PLAN_DIGEST" --repo . \
  --actor user:architect --decision accept \
  --reason 'same stable Element; refreshed observation reviewed' \
  --decided-at 2026-08-09T06:00:00Z
elements-rust correspondence apply "$PLAN_DIGEST" --repo . \
  --actor user:architect --applied-at 2026-08-09T06:01:00Z
elements-rust reconcile --repo .
```

The plan binds the authority and observation-source digests. Approval is
separate from application; apply rechecks both sources, stable identity,
compatibility, and predecessor currentness, then emits a receipt containing
the predecessor/replacement and old/new witness digests. The predecessor bytes
remain in correspondence history and resolve as `superseded`. A context filter
or consumer-owned JSONL rewrite is read-only analysis, not a replacement.

The complete brownfield sequence is also machine-discoverable without reading
this guide:

```bash
elements-rust capabilities --detail expert # full registry routes and aliases
```

Use the `brownfield.intent-correspondence-review` recipe and its registry
routes. Correspondence may pin a proposed intent revision, but remains
evidence rather than normative architecture until that intent is accepted. A
later intent revision stales evidence pinned to the older revision. Intent
acceptance and correspondence application are independent decisions: neither
operation implicitly performs the other.

## Historical references

[`planned-intent-workflow.md`](architecture/planned-intent-workflow.md) and
[`planned-intent-mvp.md`](architecture/planned-intent-mvp.md) retain v5
migration and recovery history. Their intent, robot, and migration examples
are compatibility-only; they are not alternatives to this primary workflow.

The executable scenario matrix, product gaps found during its first run, and
current repository dogfood measurements are retained in
[`elements-lifecycle-self-host-audit.md`](reviews/elements-lifecycle-self-host-audit.md).
