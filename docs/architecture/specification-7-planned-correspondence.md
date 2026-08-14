# Specification 7.2: intent roots, as-built baselines, and planned correspondence

Status: normative v7.2 specification. The Specification 7.1
planned-correspondence and rooted-intent-set surface is implemented. The v7.2
as-built baseline and assertion-basis requirements define follow-on work;
Specification 6 remains the retained compatibility baseline. Reviewed v7.1
correspondence revisions are integrated through the unified read-only
reconciliation projection without being decoded as v6.

## Problem

Specification 6 correspondence is evidence bound to an observed Element state
and snapshot. It cannot describe a reviewed future realization before code
exists without weakening evidence fields or manufacturing an observed identity.
Agents rationalizing brownfield repositories need to state where a planned
Element should appear, repeatedly compare that expectation with current source,
and retain useful implementation guidance without turning prose into a
conformance rule.

Specification 6 also permits a retained set of planned node assertions to have
no common containment anchor. A viewer then presents those nodes as unrelated
roots, and a containment evaluator can accidentally compare each node with
itself rather than compare intent placement with scaffold placement.

Brownfield repositories introduce a prior problem: they may have no trustworthy
intent authority at all. Requiring authors to recreate the existing codebase
manually before they can express a desired change is impractical, while treating
a scaffold as accepted architecture silently makes every accidental, obsolete,
generated, or otherwise incidental code shape normative.

## Brownfield as-built baselines

An **as-built baseline** is a complete proposed intent set mechanically derived
from one exact observed scaffold snapshot. It is the reviewable starting point
for a brownfield repository whose current architecture is not already represented
by a trustworthy intent set. It describes what the selected source scope contains;
it does not by itself assert that every observed fact is desired.

The as-built bootstrap workflow is:

1. Explicitly refresh or select a current scaffold snapshot.
2. Derive one bounded, deterministic proposed rooted intent graph from that
   snapshot under a declared derivation policy.
3. Review the exact graph, policy, scope, and snapshot witness.
4. Accept the complete graph as the active current-state baseline only through
   the ordinary reviewed intent-set transaction.
5. Use later Goals and reviewed, granular intent revisions to express the
   desired evolution away from that baseline.

Bootstrap planning MUST be read-only. Acceptance MUST be explicit and atomic:
it MUST NOT silently materialize accepted intent during scaffold refresh,
reconciliation, or ordinary reads. A rejected, deferred, stale, incomplete, or
tampered bootstrap plan MUST write no intent authority bytes.

An as-built bootstrap MAY append to a valid authority that retains terminal
planned-assertion history and its matching assertion-basis records. Those prior
records remain part of the exact before-state witnesses; they MUST NOT be
deleted or rewritten. A bootstrap MUST reject an authority with current
accepted planned assertions, rather than treating retained terminal history as
live intent.

An existing accepted as-built baseline MAY instead be refined through an
`as_built_addition` transaction. The planner MUST reuse the retained as-built
root, omit only assertions whose current accepted head has the same retained
as-built basis, and append bases and accepted assertion revisions atomically
for every uncovered assertion. A colliding identity with different retained
intent or basis evidence is invalid; unrelated accepted intent remains outside
the refinement delta.

The derivation policy MUST be versioned, retained with the plan, and state at
least the source scope and inclusion treatment for production source, tests,
generated code, vendored or third-party code, and unsupported languages. It
MUST identify the exact source scaffold snapshot and witness, each source
Element identity used for a derived assertion, and every deliberate omission.
The policy MUST NOT invent behavioral, ownership, layering, or other semantic
claims that cannot be supported by the selected structural observations.

An as-built baseline MAY intentionally be less detailed than the complete
scaffold when its declared policy groups or omits observations. Its closure and
omissions MUST nevertheless be deterministic and reviewable. Re-running the
same policy against the same scaffold snapshot MUST produce byte-identical
proposed records and effect manifest. A new scaffold snapshot or policy version
MUST produce a new proposal; it MUST NOT rewrite an accepted baseline.

### Assertion lifecycle and basis

`proposed`, `accepted`, `retired`, and `superseded` remain lifecycle states:
they answer whether an assertion is normative and current. `as_built`,
`authored`, and `imported` are assertion bases: they answer how the assertion
entered the authority. Basis is retained provenance, not a competing lifecycle
state, so an assertion can be both `accepted` and `as_built`.

An assertion basis MUST include sufficient immutable provenance to reproduce
its claim's origin:

- `as_built` records the scaffold snapshot and witness, derivation-policy
  identity and version, source scope, and observed Element identities.
- `authored` records the attributable reviewed architectural decision that
  introduced the assertion. It MAY name an `as_built` or `imported`
  predecessor when deliberately adapting it.
- `imported` records the upstream repository identity, upstream revision,
  upstream assertion or Element identity where available, and the import policy
  and time. It is intended for an upstream-derived assertion in a local fork;
  locally adapting it creates a new authored revision rather than overwriting
  its imported provenance.

Lifecycle transitions MUST preserve basis provenance. In particular, accepting
an `as_built` proposal produces an `accepted` assertion whose basis remains
`as_built`; retiring or superseding it likewise preserves its historical source.
Observed scaffold facts remain separate evidence even when an accepted
as-built baseline refers to them. A later scaffold refresh may show divergence,
but it cannot refresh, accept, retire, or supersede an intent assertion without
an explicit reviewed operation.

The `as-built-projection` operation reports this evidence boundary directly:
each row identifies the accepted assertion lifecycle, immutable basis witness,
baseline snapshot, observed identities, and a `current`, `diverged`, or
`indeterminate` comparison against the selected scaffold. It is read-only;
the same projection is available to session clients as
`architecture.as_built.projection`.

## Intent-set codebase roots

Every concrete intent set MUST contain at least one accepted root codebase
intent. A root codebase intent is a planned node assertion whose element kind is
`semantic/codebase`. It is a structural anchor owned by the intent authority,
not advisory text and not an observed scaffold record.

The Specification 7.2 repository-scoped MVP profile requires exactly one root
codebase intent. The general at-least-one rule deliberately leaves room for a
future intent set to represent multiple codebases without changing the record
model. Supporting more than one root requires a separately advertised profile;
until then, multiple root codebase intents are unsupported rather than silently
collapsed into one repository.

For every concrete intent set:

- a root codebase intent MUST NOT have an intent containment parent;
- every accepted non-root constituent intent MUST be reachable from exactly one
  root codebase intent through accepted direct placement or required direct
  `elements.core/semantic_member_of` assertions;
- a constituent MUST NOT be contained by, or have containment paths to, more
  than one root;
- constraints are owned by their subject or endpoint and do not independently
  count as roots or constituents;
- dependencies and other non-containment relationships MAY cross codebase-root
  boundaries in a future multi-codebase profile, but containment MUST NOT; and
- draft fragments and authoring templates are not concrete intent sets until
  retained or evaluated as an intent authority.

The root is first-class and explicit so its identity can anchor retained
containment, viewer hierarchy, reconciliation evidence, and later
multi-codebase partitioning. Implementations MUST NOT repair a missing root by
silently inserting an accepted user-intent record during a read operation.
Authoring, migration, or as-built bootstrap tooling MAY propose a deterministic
root assertion for review through the ordinary intent gate. The existing
`add-root` operation is only a migration for a rootless, otherwise trustworthy
intent set; it MUST NOT substitute for an as-built bootstrap by inferring a
complete intent graph from a scaffold.

### Root binding and containment comparison

Each intent codebase root MUST bind unambiguously to one observed scaffold
element of kind `codebase` in the same applicable project and repository scope.
Under the current profile, reconciliation therefore requires one intent root
and one observed codebase root. A missing, ambiguous, stale, or unsupported root
binding is invalid or indeterminate evidence; it MUST NOT produce a successful
self-to-self containment comparison.

Containment-shape evaluation starts both paths at these bound roots. A top-level
constituent directly contained by the intent root has intent depth one, while
its observed realization has the depth established by the applicable
`elements.core/source_contains` path from the observed codebase root. Explicit
intent containment extends the intent-side path. A descendant-path placement
remains depth-flexible only where that accepted assertion explicitly grants the
flexibility.

Detailed results MUST identify both roots, both compared paths, and whether the
reported depth is raw or normalized. Summary counts MUST distinguish evaluated
root-relative comparisons from unconstrained, unbound, or indeterminate cases.
An implementation MUST NOT count a node as `matched` merely because it selected
that same node as both descendant and comparison anchor.

Observed extractors may introduce language-specific package levels. The
scaffold `codebase` anchor is language-neutral, but any normalized-depth policy
MUST be explicit and preserve the raw `source_contains` path as evidence. Adding
a language cannot implicitly change the meaning of an existing normalized
level.

The `elements.intent_scaffold_containment_shape/2.0` derived advisory reports
the binding state and uses the explicit `identity_v1` normalization policy. It
therefore preserves every raw containment level for Rust, Go, Python,
mixed-language, and unknown future scaffold shapes. Each detailed comparison
names the intent and observed roots and revisions, raw and normalized paths and
depths, evidence witnesses, and a typed rationale. Root codebase assertions are
binding anchors rather than depth-zero findings, so a root or parentless node
cannot become a successful comparison merely by anchoring to itself.

### Repository-scale dogfood

The Specification 7.1 transaction path is exercised by
`hhp_lab_scale_migration_reconciliation_replacement_and_recovery_are_atomic`.
The test uses a temporary, synthetic authority shaped from a read-only
2026-08-13 measurement of HHP-Lab: its 1,025,292-byte v6 authority had 196
assertion heads, 91 active node heads, 112 correspondence heads, and 87 selected
correspondence heads. HHP-Lab itself is not mutated by this conformance test.

The synthetic authority is at least one million bytes and retains those four
population bounds. One end-to-end run proves rootless inspection, deterministic
reviewed add-root migration, root-consistent viewer projection, root-relative
reconciliation evidence, root-only and populated replacement, retained old
history, concurrent exact application, stale rejection, fail-before-write
capacity handling, receipt recovery after an authority commit, and byte-stable
retry. Replacement previews all independent terminal revisions from the same
validated current-head snapshot and validates the prospective set once; this
keeps repository-scale planning bounded without weakening compare-and-set
validation.

Specification 7.2 is the architecture-specification version. It does not rename
the existing `elements.planned-correspondence/1.0` wire schema, the v6 intent
record schema, or their append-only authorities. The v7.2 basis and bootstrap
requirements require independently advertised record and operation schemas
before implementation; a future wire change MUST append revisions rather than
rewrite v6 or v7.1 history.

## Records

`planned_correspondence` is prospective normative intent anchored to one stable planned
assertion. Its legacy structured `match` selects one direct counterpart by exact
normalized repository-relative path, Element kind, and optional language. A
record may additionally provide a v6-compatible `selection` with path patterns
or semantic-locator values and an explicit cardinality. In that mode `match`
remains the exact human-facing anchor while `selection` determines the observed
candidate set.

```json
{
  "schema_version": "elements.planned-correspondence/1.0",
  "record_type": "planned_correspondence",
  "planned_correspondence_id": "planned-correspondence:account-service",
  "planned_assertion_id": "plan:account-service",
  "planned_assertion_revision_id": "assertion-revision:account-service:2",
  "planned_assertion_witness": "sha256:<exact-planned-assertion-witness>",
  "applicability": {"project_id": "project:service"},
  "match": {
    "element_kind": "file",
    "repo_relative_path": "src/domain/accounts/service.py",
    "language": "python"
  },
  "selection": {
    "selector": {
      "element_kinds": ["file"],
      "path_patterns": ["src/domain/*.py"]
    },
    "cardinality": "one_or_more"
  },
  "advisory": "Planned move of src/accounts.py."
}
```

`advisory` is optional, bounded nonblank text. The MVP content-witnesses the
complete planned input in its resolution and returns the advisory to agents, but never consults it for
candidate selection, state, cardinality, conformance, or fulfillment. Anything
required for conformance must be structured.
The assertion revision and witness fields are optional for byte-readable 1.0
records; when supplied, resolution requires that exact accepted v6 assertion
revision and otherwise returns typed indeterminate evidence.

`resolved_correspondence` is derived evidence. Ordinary resolution is read-only
and ephemeral. It reports the planned identities, state, typed reason, ordered
observed candidates and their witnesses, the exact planned-input witness,
current snapshot when available, and
the unchanged advisory for orientation.

## Candidate selection and cardinality

Without `selection`, the exact-path MVP rules remain unchanged:

- one exact applicable candidate: `satisfied`;
- more than one: `ambiguous`;
- none with complete compatible source coverage: `missing`. For the v6
  `ObservationCoverageRecord` contract, compatible source coverage is a
  complete record at the current snapshot and project whose selector is
  `elements.core/source_contains` or `elements.family/source` in the source
  semantic plane;
- none without complete compatible source coverage: `indeterminate`.

With `selection`, the supported v6 selector dimensions are element kinds,
semantic-locator values, and `*`/`?` path patterns over observed repository
paths. Tags are rejected because v6 observed Elements do not carry a generic
tag authority. Cardinality uses the established mapping vocabulary:

- `one`: exactly one candidate is required;
- `one_or_more`: at least one candidate is required;
- `zero_or_one`: zero or one candidate is permitted;
- `any`: any non-empty candidate set is accepted.

More than one candidate under `one` or `zero_or_one` is
`ambiguous`/`selector_cardinality_exceeded`. A complete source snapshot with
no candidates is `missing` for `one`, `one_or_more`, and `any`; it is satisfied
as `selector_zero_or_one_absent` for `zero_or_one`. Incomplete coverage remains
`indeterminate` even for optional cardinality. Broad selectors cannot be
combined with move, split, or merge transitions: those contracts retain exact
source and output anchors.

The CLI authoring helper exposes this without manual JSON construction:

```bash
elements-rust correspondence planned-template \
  --planned-correspondence-id planned-correspondence:services \
  --planned-assertion-id plan:services \
  --project-id project:service \
  --path src/services.py --language python \
  --selector-path-pattern 'src/*.py' \
  --selector-cardinality one-or-more \
  --revision-id planned-correspondence-revision:services:1
```

The batch operation remains bounded at the correspondence-row level and a
selector detail row returns at most 128 candidates. When that candidate bound
is reached, the response marks `candidates_truncated`; exact-cardinality
claims become indeterminate, while existential cardinalities retain their
qualified satisfied reason. A repository family can therefore be oriented
without one planned JSON record per file or an unbounded response.

## MVP evaluation

- one exact applicable candidate: `satisfied`;
- more than one: `ambiguous`;
- none with complete compatible source coverage: `missing`. For the v6
  `ObservationCoverageRecord` contract, compatible source coverage is a
  complete record at the current snapshot and project whose selector is
  `elements.core/source_contains` or `elements.family/source` in the source
  semantic plane;
- none without complete compatible source coverage: `indeterminate`.

Absence never becomes `missing` merely because a path is not present. A stale,
partial, absent, or conflicting observation basis remains indeterminate.

## Structured brownfield transitions

Dogfood may attach an optional structured `transition` to a planned
correspondence. It contains a stable `group_id`, a primary source path and
match anchor, and bounded `expected_output_paths`. A move has one expected
output; a split has at least two; a merge has at least two source anchors and
exactly one output. The target `match.repo_relative_path` must be one of those
outputs. Additional merge sources use `additional_sources`, not advisory
prose, and the transition identity is shared by all planned records for one
split or merge.

Transitions can declare `legacy_source_policy` as `must_disappear` or
`may_coexist`. Moves and merges default to `must_disappear`; splits default to
`may_coexist` so incremental output realization remains useful. A target that
appears while a required legacy source remains is typed `misplaced` with
`source_still_present`; an allowed legacy source is reported as satisfied with
the distinct `exact_match_legacy_source_allowed` reason.

An optional `identity_policy` distinguishes `preserve` from `recreate`. A
preserving transition is only satisfied when the current v6 correspondence
history contains an exact supersession from a witnessed source Element to the
target Element; otherwise the result is `indeterminate` /
`identity_continuity_unproven`. `recreate` is an explicit declaration that no
continuity claim is being made.

With current complete source coverage, resolution additionally reports:

- `misplaced` / `source_still_present` when the expected target is absent but
  the structured source anchor remains observed;
- `partially_realized` / `partially_realized_split` when a split has at least
  one other expected output observed but the requested output is absent.

The response echoes the transition and returns bounded `related_candidates`
with observed paths so agents can distinguish these findings from an ordinary
missing target. A merge with only some source anchors observed is
`partially_realized` / `partially_realized_merge`; with all sources observed
and no target it is `misplaced` / `merge_sources_still_present`. Without
complete coverage, the result remains `indeterminate`.

## Reviewed retention

Reviewed v7.1 correspondence revisions use a distinct append-only authority:
`.elements/elements.planned-correspondence.jsonl`. Review plans, decisions,
and application receipts live in the separate
`.elements/elements.planned-correspondence-decisions.jsonl` ledger. Neither
file is a v6 record stream, and applying a v7.1 correspondence revision never
appends to `.elements/elements.v6.jsonl`.

The reviewed lifecycle is:

1. `correspondence plan-planned` creates a write-free plan pinned to the v7.1
   store witness and exact next revision.
2. `correspondence approve-planned` appends an attributable accept, reject, or
   defer decision to the v7.1 correspondence review ledger.
3. `correspondence apply-planned` appends the accepted revision and an
   immutable receipt after compare-and-set validation.

An applied revision is active unless its structured `lifecycle` is explicitly
`deferred`, `withdrawn`, or `superseded`. A later active revision uses the
ordinary exact predecessor fields to replace an earlier revision; terminal
revisions remain in the append-only store and resolve to typed lifecycle states
instead of being evaluated against source observations. Review `reject` and
`defer` decisions never authorize application, while an explicitly reviewed
terminal revision supplies durable withdraw/supersede history.

For fresh-context authoring, `correspondence planned-template` emits a
validated revision envelope and canonical witness from exact IDs and paths;
structured move/split fields are supplied as flags rather than hand-written
JSON. By default it discovers the current accepted assertion revision from the
selected repository; explicit revision and witness flags are available when a
caller is working from an already selected authority. The command is
write-free and its output can be passed directly to `plan-planned`.

Exact retries are idempotent. A revision is never overwritten; later changes
must name the immediate predecessor revision and its content witness. Resolving
one planned record remains read-only and ephemeral by default; retention of a
resolved result is a separate explicit workflow concern. Once an accepted v7.1
revision is applied, ordinary `reconcile` discovers every applicable current
revision in one bounded operation and emits a
`planned_correspondence_resolution` row alongside v6 reconciliation rows.
The row carries the exact v7.1 correspondence revision witness and any typed
`v6_correspondence` or `physical_placement` conflict; consumers branch on the
conflict kind and reason identity rather than parsing explanatory text.

Bare `reconcile` does not write either the v7.1 correspondence store or a
resolved result. An explicit `--explainable`, `--bundle`, or `--retain` workflow
includes the v7.1 revision and derived resolution in the selected evidence
bundle. Checkpoint promotion preserves that evidence as part of the bundle
while keeping the v7.1 revision family separate from `elements.v6.jsonl`.

```bash
elements-rust scaffold --repo .
elements-rust correspondence resolve-planned \
  --input docs/examples/elements-lifecycle/planned-correspondence.json

# Resolve every current accepted revision in one bounded batch.
elements-rust correspondence resolve-planned-batch --repo . --limit 32
```

Resolution requires no approval, retention, copied snapshot witness, or manual
candidate selection. Durable authoring and lifecycle mutation use the reviewed
architecture gate; routine resolution remains bounded and read-only.
The batch form reports counts for the complete current set while returning only
the requested deterministic detail page, so agents do not need one process per
planned record.

The CLI regression `reviewed_planned_correspondence_round_trips_into_batch_reconciliation`
also proves the fresh-context durable path: `planned-template` output is
planned, approved, and applied through the separate v7.1 correspondence gate,
then discovered by `resolve-planned-batch` with a satisfied aggregate result. It also measures
the scenario locally: the latest run used 9 CLI invocations, approximately
2,132 response tokens from emitted bytes, 1 exact retry, 3 copied plan-digest
uses, 0 copied witnesses, 0 manual JSON fields, 0 ambiguous aggregate results,
and 1 freshness-honesty check in approximately 150 ms. These measurements are captured
alongside the behavioral assertions, making orientation cost visible without
changing the read-only reconciliation contract.

The CLI regression `complete_transition_coverage_reports_misplaced_and_partial_split`
dogfoods the incremental path in a temporary Python-shaped repository: a move
progresses from legacy-source evidence to a satisfied target, a split progresses
from partial output to both outputs, and legacy cleanup reaches final satisfied
state. It asserts that the reviewed intent bytes remain unchanged across each
observation refresh and realization step; no correspondence supersession is
needed merely because the observed snapshot advanced.

## Version and migration boundary

These contracts are an additive Specification 7.2 surface. Applied v7.1 planned
inputs remain canonically retained in their own append-only store and are
discovered by the ordinary reconciliation surface. Existing v6 records and
content witnesses remain byte-identical and readable. A v6 correspondence is
not reinterpreted as planned correspondence, and a planned correspondence is
not incomplete v6 evidence. The v7.2 as-built/basis model must advertise its
new record schemas independently, append revisions rather than rewrite history,
and preserve typed conflicts with explicit v6 correspondence and source-plane
placement. Bundle and checkpoint consumers accept the optional typed v7.1
evidence section while continuing to treat v6 authority as independent.

Identity-continuity, selector tags, selector-backed transitions, and reviewed
durable-retention semantics beyond the current append-only gate remain deferred
until these contracts are further dogfooded. Advisory text may describe those
possibilities but cannot substitute for their future structured contracts.
