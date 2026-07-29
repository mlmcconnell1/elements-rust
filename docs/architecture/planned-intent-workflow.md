# Planned architecture intent workflow

Status: retained v5 migration and recovery reference. The `--robot-*` examples
below record the historical workflow and are no longer callable after the
structural-surface retirement. New work uses native v6 assertions plus the
canonical `plan`, `reconcile`, `explain`, `approve`, and `apply` verbs.

Planned intent records what a repository is supposed to become. The scaffold
records what source extraction can prove today, and annotations describe the
meaning of observed elements. Keeping these artifacts separate lets an agent
compare implementation reality with reviewed architectural decisions without
turning an inference into a requirement.

The canonical files are:

- `.elements/elements.scaffold.jsonl` — deterministic observed facts;
- `.elements/elements.annotations.jsonl` — semantic enrichment of observed IDs;
- `.elements/elements.intent.jsonl` — desired elements, relationships, and policies.

## Specification 5.0 authoring boundary

New v5 planned Elements use `elements.intent/3.0` retained revisions. Author a
stable `planned_element_id`, an exact revision `id`, a contiguous positive
`revision`, a SHA-256 `content_witness`, `recorded_at`, and either
`plan_kind:"concrete"` or `plan_kind:"composed"`.

Concrete plans declare one `primary_realization` and its
`realization_binding_revision_id`. Additional artifacts are supporting
evidence, not additional counterparts. Composed plans declare no direct
counterpart and derive their architecture status from children. Work
commissioning is recorded only through typed `realization_work_refs` to Beads;
Bead status and Goal fulfillment never satisfy architecture conformance.
Withdrawal, non-applicability, replacement, and supersession are explicit
retained lifecycle decisions.

The examples below describe the existing v4 migration and legacy operational
commands. They remain useful as migration inputs. Reconciliation, robot,
change-ledger, and protocol 1.1 session projections now expose their independent
v5 capabilities; consumers still rely on advertised capabilities rather than
inferring support from an accepted record schema.

Before authoring v5 replacement revisions, classify every retained legacy plan
without changing the source:

```bash
elements-rust intent migration-audit-v5 \
  --source .elements/elements.intent.jsonl \
  --scaffold .elements/elements.scaffold.jsonl
```

The audit preserves legacy plan/project identities and migration witnesses and
returns exactly one of seven closed dispositions per plan. Multi-match and
overlap cases require human review. The command never writes records or invents
a composed-plan decomposition.

The dogfood repository retains the reviewed specification-4 source slice at
`.elements/elements.intent.v4-v5-source.jsonl`. Its unambiguous Specification
5.0 plans have native retained revisions in `.elements/elements.intent.jsonl`.
The reviewed disposition for conceptual `plan:v5-system-conformance` is
**retention on the legacy compatibility path**: it remains one conceptual
conformance-evidence grouping, is not decomposed into synthetic architectural
children, and keeps its two stable relationships to
`plan:v5-system-compliance` and `plan:v4-change-provenance-conformance`. A later
withdrawal, not-applicable, replacement, supersession, or genuine architectural
decomposition would require a new explicit review.

The retained slice has 14 planned Elements: the two pre-existing contextual
parents (`plan:elements-rust` and `plan:conformance`) plus the complete 12-plan
Specification 5.0 proposal. A read-only v5 migration audit classifies eight
file plans as `concrete_one_to_one_candidate` and the other six as
`unmapped_conceptual_record`, with zero missing, multi-match, overlap,
lifecycle-decision, or already-composed cases. The canonical stream retains all
12 stable plan identities: 11 as native `elements.intent/3.0` histories whose
proposed revision 1 and accepted revision 2 preserve exact source-sequence and
source-record-digest witnesses, and `plan:v5-system-conformance` under the
reviewed legacy disposition above.

The source slice intentionally contains only planned Elements. The 13
pre-migration v5 relationship identities remain canonical, unmodified
`elements.intent/2.0` records in `.elements/elements.intent.jsonl`:

- `plan-rel:v5-service-schema`, `plan-rel:v5-realization-schema`,
  `plan-rel:v5-projection-realization`, and `plan-rel:v5-projection-schema`;
- `plan-rel:v5-viewer-projection` and `plan-rel:v5-viewer-protocol`;
- `plan-rel:v5-anchor-engine-schema`, `plan-rel:v5-anchor-service-engine`, and
  `plan-rel:v5-anchor-service-schema`;
- `plan-rel:v5-planning-v4-migration` and
  `plan-rel:v5-planning-v4-reference`;
- `plan-rel:v5-conformance-system` and `plan-rel:v5-conformance-v4`.

This accounting preserves every pre-migration identity without treating
relationship retention as a plan migration or changing the
`reference_version:"4.0"` external-reference envelope. The 11 current native
revisions, the retained legacy conformance record, and all 13 relationships
were promoted only after explicit human approval of the complete 25-record
proposal bound to
`sha256:0328b77b0386c904bd762bcfedc0f57ee8a7b2044967e3d4e72d222bb9b9d5da`.
Future proposed records still require a new complete, reviewed promotion digest
before they become accepted.

## System-v4 canonical migration

The canonical stream in this repository has been migrated from schema `1.1` to
the provider-native `elements.intent/2.0` representation. Every cutover record
keeps its native intent ID and semantic fields, adds the stable Elements project
identity, and carries an exact source-sequence and source-record digest witness.
New native v4 records use the same stable project identity without fabricating a
migration witness. Neither form gains Goal references, Goal predicates, Bead
lifecycle state, or generic execution fields; architecture intent remains
Elements-owned.

The cutover workflow validates all prerequisites and both representations before
writing anything:

```bash
# Read-only preview: inventory and both semantic and assessment parity proofs.
elements-rust intent migrate-v4 --dry-run

# Apply only after reviewing the preview.
elements-rust intent migrate-v4

# Read-only deterministic verification of the frozen cutover and evolved target.
elements-rust intent migration-check
elements-rust intent validate
```

The apply operation first retains the exact source bytes at
`.elements/elements.intent.v1.jsonl`, then atomically writes the canonical target
and `.elements/elements.intent.migration.json`. It refuses to replace a retained
source file whose bytes differ. The report accounts for every source record and
pins source and target assessment digests against the same content-addressed
scaffold. The scaffold filename and SHA-256 digest identify the exact observed
facts used for the proof even after the working repository evolves.

After cutover, `intent import`, `intent upsert`, and reviewed promotion may evolve
the canonical stream. Author native records with schema `elements.intent/2.0` and
the repository's `project_id`, omitting `migration`. Updating a cutover ID likewise
replaces its witnessed representation with a native v4 record. `migration-check`
continues to verify the retained source and immutable report, requires every
cutover ID to remain represented, and accepts an exact-witnessed native v5
planned-revision history as the continuing representation of a cutover planned
identity. It rejects changes to records that still claim an unverified migration
witness and reports unchanged, updated-native, appended-native, and
compatibility-addition counts separately. Schema `1.1` remains accepted for
compatibility additions, but native v4 is the canonical post-migration authoring
form.

For recovery, validate the retained stream, restore its exact bytes as
`.elements/elements.intent.jsonl`, and retain the migration report as audit
evidence. Because restoration overwrites the canonical target, follow the
repository's destructive-action approval policy before performing it. A later
retry must run the dry-run and apply workflow again rather than editing migrated
records or their witnesses by hand.

## Greenfield: start broad and refine one branch

Create `.elements/initial-plan.jsonl` before implementation. A conceptual element
does not need a mapping. A more specific child can state exactly what evidence
will satisfy it:

```jsonl
{"schema_version":"1.1","record_type":"planned_element","id":"plan:service","provenance":"declared","name":"Application service","specificity":"conceptual","lifecycle":"accepted"}
{"schema_version":"1.1","record_type":"planned_element","id":"plan:api","provenance":"declared","name":"HTTP API","specificity":"capability","lifecycle":"accepted","realization":"composed","parent_id":"plan:service"}
{"schema_version":"1.1","record_type":"planned_element","id":"plan:api-handler","provenance":"declared","name":"Request handler","specificity":"file","lifecycle":"accepted","realization":"expected","parent_id":"plan:api","mappings":[{"id":"handler-file","selector":{"path_globs":["src/api/handler.rs"]},"requirement":"required","cardinality":"one"}]}
```

Validate the prospective stream, preview the mutation, then import it:

```bash
elements-rust intent validate --input .elements/initial-plan.jsonl
elements-rust intent import --input .elements/initial-plan.jsonl --dry-run
elements-rust intent import --input .elements/initial-plan.jsonl
elements-rust intent view --record-type planned_element
```

After source files exist, scaffold and compare the plan with reality:

```bash
elements-rust scaffold --repo . --out .elements/elements.scaffold.jsonl
elements-rust .elements/elements.scaffold.jsonl --robot-plan
elements-rust .elements/elements.scaffold.jsonl --robot-plan-node plan:api-handler
elements-rust .elements/elements.scaffold.jsonl --robot-reconcile
```

Here `plan:api` becomes conforming only after all of its required direct
children are satisfied. `plan:service` remains intentionally underspecified
because it did not opt into `realization:"composed"`. Robot plan output reports
the composed parent's required, satisfied, missing, and indeterminate child IDs
separately from direct mapping evidence.

Generate canonical mapping clauses from an observed ID or path instead of
copying identity fields by hand:

```bash
elements-rust intent mapping --scaffold .elements/elements.scaffold.jsonl \
  --id src/api/handler.rs --mapping-id handler-file
```

The response recommends the persistent element ID and also returns the full
semantic locator plus a kind-qualified path selector. Exact locators retain
every emitted identity field; path selectors include `kinds` so a file does
not also match declarations located within it.

The conceptual parents are deliberately underspecified. They remain visible
and reconcile as `indeterminate`; they are not missing or violated. The mapped
file is `missing` until its selector resolves, then becomes `satisfied`.

To refine only the API branch, import additional children. Stable parent IDs do
not change, and siblings can remain conceptual:

```jsonl
{"schema_version":"1.1","record_type":"planned_element","id":"plan:api-validate","provenance":"declared","name":"Validate request","specificity":"function","lifecycle":"proposed","realization":"expected","parent_id":"plan:api","mappings":[{"id":"function","selector":{"kinds":["function"],"path_globs":["src/api/handler.rs"]},"requirement":"required","cardinality":"one"}]}
```

```bash
elements-rust intent import --input .elements/api-refinement.jsonl --dry-run
elements-rust intent import --input .elements/api-refinement.jsonl
```

`proposed` records are reviewable but not evaluated. Change the complete record
to `accepted` only after review, using `intent upsert`.

### Human-reviewed lifecycle promotion

When a plan contains many related proposed elements and relationships, generate
a bounded promotion proposal instead of editing each record by hand:

```bash
elements-rust intent promotion --all-proposed > .elements/promotion-review.json
```

The command is read-only. Its JSON includes every selected record, parent and
relationship context, mappings, warnings, the exact accepted-record mutation
preview, and a SHA-256 `proposal_digest`. Narrow a review with repeated `--id`
arguments or `--parent-id`; exactly one selection mode is required. A truncated
proposal has `status:"review_incomplete"` and cannot be applied.

An agent must show the human reviewer the proposal's `items`, `warnings`, and
`mutation_preview`, then ask the included `approval_prompt`. Generating a
proposal is not approval. The agent must not run the mutating command until the
human explicitly approves that exact proposal. After approval, use the same
selection and bind confirmation to its digest:

```bash
elements-rust intent promote --all-proposed \
  --confirm-proposal 'sha256:<reviewed-digest>' \
  --dry-run

elements-rust intent promote --all-proposed \
  --confirm-proposal 'sha256:<reviewed-digest>'
```

`--dry-run` validates and reports the atomic promotion without writing. The
non-dry run changes only selected planned lifecycles from `proposed` to
`accepted`, preserving all other fields, record order, provenance, and
unrelated records. If the intent stream or selection changed after review, the
digest no longer matches and the command refuses to write; generate a new
proposal and obtain fresh approval. Reapplying an already-consumed proposal is
also rejected rather than silently succeeding.

An all-proposed plan reports `status:"not_evaluated"`, a typed
`proposed_intent_awaiting_review` reason, `awaiting_review_count`, and a
human-approval action in robot plan and reconciliation output. This is separate
from `--robot-progress`, which measures enrichment coverage of observed
scaffold nodes rather than planned-intent conformance.

## Brownfield: plan only new work

An existing repository does not need a retrospective plan for every file.
Scaffold it first, then add intent only for the new audit capability:

```bash
elements-rust scaffold --repo . --out .elements/elements.scaffold.jsonl
elements-rust .elements/elements.scaffold.jsonl --robot-summary
```

```jsonl
{"schema_version":"1.1","record_type":"planned_element","id":"plan:audit","provenance":"declared","name":"Audit trail","specificity":"capability","lifecycle":"accepted"}
{"schema_version":"1.1","record_type":"planned_element","id":"plan:audit-writer","provenance":"declared","name":"Audit writer","specificity":"file","lifecycle":"accepted","realization":"expected","parent_id":"plan:audit","mappings":[{"id":"writer-file","selector":{"kinds":["file"],"path_globs":["src/audit/writer.rs"]},"requirement":"required","cardinality":"one"}]}
```

```bash
elements-rust intent validate --input .elements/audit-plan.jsonl
elements-rust intent import --input .elements/audit-plan.jsonl
elements-rust .elements/elements.scaffold.jsonl --robot-plan-node plan:audit-writer
elements-rust .elements/elements.scaffold.jsonl --robot-reconcile
```

Unrelated brownfield files are not `unexpected`. Planned intent is open-world;
only explicit mappings and relationships make conformance claims. Existing
`relationship_rule` allow lists retain their policy semantics and can still
report undeclared edges when that closed-world behavior is wanted.

For agent implementation loops, request only actionable deviations:

```bash
elements-rust .elements/elements.scaffold.jsonl --robot-plan --actionable-only
```

Every plan node and relationship has a `conformance` value (`conforming`,
`gap`, `underspecified`, or `not_evaluated`) and an `actionable` boolean.
`--mismatches-only` remains the broad audit view and includes deliberate
underspecification; `--actionable-only` returns implementation gaps without
that conceptual-design noise. Session clients can pass `actionable_only` to
`view/planHierarchy` for the same semantics.

When `--actionable-only` returns at least one candidate, the response contains
one bounded `preserve_bead_for_managed_change` advisory. Actionable
`--robot-plan-node` detail contains the same advisory. It reminds a caller that,
if a Bead is created and the gap is implemented, the resulting managed Element
change should cite that Bead ID in `bead_refs`. Conforming, underspecified,
proposed, deferred, superseded, empty, and other non-actionable results omit the
advisory; Elements never creates, queries, or mutates Beads on these read paths.

## Lifecycle, review, and supersession

Lifecycle is explicit:

- `proposed` is visible but not evaluated;
- `accepted` is evaluated when its applicability conditions match;
- `deferred` is retained but not evaluated;
- `superseded` is history and is not evaluated.

Do not overwrite a decision merely to hide its history. Add the replacement as
an accepted record whose `supersedes` list names the old record, and upsert the
old record with lifecycle `superseded`. Validate both changes as one prospective
batch before importing them:

```bash
elements-rust intent validate --input .elements/supersession.jsonl
elements-rust intent import --input .elements/supersession.jsonl --dry-run
elements-rust intent import --input .elements/supersession.jsonl
```

`intent import` merges records by stable ID and preserves unrelated records.
`intent upsert` accepts exactly one complete record:

```bash
elements-rust intent upsert --input .elements/one-reviewed-record.json
elements-rust intent view --id plan:api --limit 1
```

Canonical intent uses `declared` or `imported` provenance. Agent-authored
proposals should remain `proposed` until a human or authorized workflow reviews
them. Neither reconciliation nor enrichment silently accepts, rewrites, or
supersedes intent.

## Enrichment is evidence about reality, not desired state

Annotations may summarize an observed file, assign a layer, or record inferred
responsibilities. They do not create planned elements and their prose is not
used for probabilistic mapping. MVP mappings resolve only explicit CCSM IDs,
exact semantic locators, or deterministic selectors. Raw CCSM tags and layers
declared by applicable `layer` intent can participate in selectors; annotation
summaries and embeddings cannot.

If implementation meaning changes, update enrichment. If the desired design
changes, submit and review an intent mutation. Often both artifacts change, but
they remain separate claims with separate provenance.

## Migrating a policy-only intent file to planned schema 1.1

Existing version `1.0` `intended_boundary`, `relationship_rule`, `layer`,
`ownership`, and `applicability` records remain valid and coexist with version
`1.1` planned records in the same JSONL stream. No bulk conversion is required:

1. Validate the existing `.elements/elements.intent.jsonl` unchanged.
2. Add `planned_element` records only where durable desired structure is useful.
3. Add `planned_relationship` records only when both planned endpoints exist.
4. Keep policy records for observed-graph constraints; do not duplicate them
   mechanically as planned relationships.
5. Inspect `--robot-plan` and `--robot-reconcile`, then refine ambiguous mappings
   explicitly rather than relying on names or summaries.

The compact fixture at
[`testdata/planned-intent`](../../testdata/planned-intent) demonstrates a mixed
conceptual/file plan and an observed relationship.
