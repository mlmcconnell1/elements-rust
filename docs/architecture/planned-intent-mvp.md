# Planned architecture intent MVP

Status: retained v5 compatibility and migration reference. New architecture
work uses native v6 assertions and the canonical `plan`, `reconcile`, `explain`,
`approve`, and `apply` verbs documented in
[`../elements-lifecycle.md`](../elements-lifecycle.md).

## Purpose

Planned architecture intent records desired structure independently of the
observed CCSM graph. A plan may stop at conceptual components or refine any
branch into packages, files, declarations, or members. Reconciliation compares
only claims that the plan actually makes; omitted detail is not a violation.

The canonical artifact remains `.elements/elements.intent.jsonl`. Existing boundary,
relationship-rule, layer, ownership, and applicability records continue to
describe policies over observed elements. Planned records add desired elements
and desired relationships; they do not replace those policy records.

## Specification 5.0 retained revisions

Specification 5.0 planned Elements use schema `elements.intent/3.0`. Each
`planned_element` carries two identities:

- `planned_element_id` is the stable living identity used by Goals, parent
  relationships, and other current-plan references.
- `id` identifies one immutable retained revision of that planned Element.

Revisions start at `1`, are contiguous within the stream, and carry a
SHA-256 `content_witness` plus `recorded_at`. A new decision appends a new
revision instead of replacing prior evidence. The stable identity and
`project_id` cannot change across revisions.

A v5 planned Element declares `plan_kind:"concrete"` or
`plan_kind:"composed"`. A live concrete plan with
`realization:"expected"` declares exactly one primary realization mechanism:
one observed Element ID, one exact semantic locator, or one selector. The
`realization_binding_revision_id` identifies the retained binding decision.
Legacy `mappings`, including `one_or_more`, are rejected on v5 records so a
many-node implementation cannot be silently treated as several primary
counterparts.

Supporting observed artifacts belong in `supporting_observed_evidence`. They
may overlap and may be numerous, but they never become primary counterparts.
Beads commissioned to realize, revise, verify, or investigate a planned
Element belong in `realization_work_refs`; each entry contains a typed
Beads-owned `bead_ref`, role, rationale, provenance, and timestamp. These are
cross-domain breadcrumbs, not architecture-conformance evidence.

A composed plan has children and no direct primary realization. Its
architecture status is derived from its current children. Terminal
`withdrawn` and `not_applicable` revisions require an explicit
`lifecycle_decision`; replacement and supersession decisions also name the
replacement stable identity. Absence of an observed counterpart remains a
visible plan-to-reality gap unless such an explicit no-realization decision
applies.

The provider schema and stream validator enforce these retained-revision
contracts. Reconciliation, robot, change-ledger, and session-protocol
projections are being migrated separately; until those projections advertise
their v5 capabilities, consumers must not infer v5 support from their legacy
plan output.

## Records

### `planned_element`

A planned element has a stable intent identity, a human-facing name and
description, a specificity, a lifecycle state, and optional parent and
observation mappings.

```json
{"schema_version":"1.1","record_type":"planned_element","id":"plan:auth","provenance":"declared","name":"Authentication","description":"Verifies identities and issues tokens","specificity":"conceptual","lifecycle":"accepted","realization":"unspecified"}
```

Specificity is one of `conceptual`, `capability`, `package`, `file`, or
`function`. It describes the precision of the intent, not a
required observed CCSM kind. A child may be more specific than its parent, and
siblings may have different specificity.

`parent_id` forms the planned hierarchy. Parent references must resolve to
another planned element and must be acyclic.

`realization` is `unspecified`, `expected`, `composed`, or `not_applicable`. An
unspecified element makes no code-level conformance claim. An expected element
carries one or more named `mappings`; each mapping uses exactly one
deterministic mechanism: explicit observed element IDs, exact semantic locators,
or an `IntentSelector`. Mapping cardinality is `one`, `one_or_more`,
`zero_or_one`, or `any`. Mappings are evaluated independently so partial and
conflicting declarations remain explainable.

A composed element has at least one direct child and no direct mappings. Its
realization is derived bottom-up from its required children. Accepted,
applicable direct children participate unless they are superseded or explicitly
`not_applicable`; proposed or deferred children keep the composition
indeterminate. All required children must be satisfied for the parent to be
composed and conforming. A missing child makes the parent missing, while any
other unresolved child makes it indeterminate. Nested compositions use the same
single bottom-up pass. This is opt-in: an `unspecified` conceptual parent stays
underspecified even when every child happens to conform.

### `planned_relationship`

A planned relationship connects two planned element IDs and names one observed
dependency kind expected between their resolved elements.

```json
{"schema_version":"1.1","record_type":"planned_relationship","id":"plan-rel:api-auth","provenance":"declared","source_id":"plan:api","target_id":"plan:auth","kind":"calls_into","lifecycle":"accepted","realization":"expected","observed_kinds":["call"],"enforcement":"warning","rationale":"Requests authenticate before application dispatch"}
```

Both endpoints must resolve to planned elements. The relationship is evaluated
only when both endpoints have determinate observed mappings.

## Lifecycle and applicability

Lifecycle is one of:

- `proposed`: retained and visible, but not evaluated.
- `accepted`: active and evaluated when applicable.
- `deferred`: retained and visible, but not evaluated.
- `superseded`: historical and not evaluated. An accepted replacement names
  the historical record in its `supersedes` list.

Existing `applicability` records may reference planned records. An accepted
record that is excluded by repository, branch, profile, or environment is not
evaluated. Lifecycle and applicability are reported independently so consumers
can explain why a record was skipped.

Only `declared` and `imported` provenance are valid for canonical intent.
Agents may propose records, but acceptance is represented by lifecycle and
record provenance rather than silently rewriting intent from enrichment.

## Deterministic resolution

Resolution evaluates each mapping declaration independently. Explicit element
IDs resolve through the model identity index, semantic locators resolve through
the exact locator index, and selectors use the existing semantics: fields are
conjunctive and values within a field are alternatives. Selector tags are raw
CCSM element tags; selector layers are derived from applicable `layer` intent.
Names, descriptions, enrichment summaries, embeddings, and model guesses do
not resolve planned elements in the MVP.

Resolution states are:

- `unmapped`: realization is unspecified; this is deliberate underspecification.
- `missing`: an expected required mapping matched no observed element.
- `matched`: all required mappings satisfy their cardinality.
- `composed`: all required direct children are satisfied.
- `indeterminate`: one or more required children cannot yet make a conformance
  claim.
- `ambiguous`: a locator or mapping exceeds its permitted cardinality.
- `partial`: some required mappings match and others do not.
- `conflict`: explicit mapping declarations resolve incompatibly.

Each result includes the selector and matched observed IDs as evidence.

## Reconciliation

Accepted, applicable planned elements reconcile as follows:

| Plan condition | Finding state | Meaning |
| --- | --- | --- |
| Realization is unspecified | `indeterminate` | Deliberately underspecified; no conformance claim |
| Required mapping has no matches | `missing` | Planned implementation not observed |
| Cardinality exceeded | `indeterminate` | Mapping is ambiguous and needs an explicit refinement |
| Mapping satisfies cardinality | `satisfied` | Planned element has observed implementation |
| Every required child of a composed element is satisfied | `satisfied` | Parent is satisfied by child composition, not a direct scaffold mapping |
| A required composed child is missing | `missing` | Parent reports the missing child IDs |
| A required composed child is otherwise unresolved | `indeterminate` | Parent reports the indeterminate child IDs |
| Explicit descendant lies outside an explicitly mapped parent | `violated` | Planned containment disagrees with observed containment |
| Planned relationship is not observed | `missing` | Required dependency is absent |
| Planned relationship is observed | `satisfied` | Required dependency exists between the mapped endpoints or their contained descendants |

Unexpected observed elements are not reported merely because the plan is
partial. Existing allowed relationship rules may still opt into reporting
undeclared observed edges. The MVP does not claim that every observed element
must have a planned counterpart.

Relationship reconciliation rolls observed dependencies up through transitive
containment. For example, a package-to-package planned relationship is
satisfied by a matching import between files contained by those packages. The
observed dependency remains the finding evidence, so its concrete endpoints
and provenance are not replaced by a synthetic package edge.

Stable finding IDs are derived from category and intent ID (plus a fixed child
or relationship key when needed), never from state or candidate matches. Thus a
finding keeps its identity as implementation catches up with intent. Findings
preserve intent and observed evidence separately.

Robot plan and reconciliation responses use top-level `status:"evaluated"`
only when at least one returned plan item or applicable intent was evaluated.
They use `status:"not_evaluated"` when every plan item is excluded by lifecycle
or reconciliation evaluated no intent IDs. Item-level conformance and the
`evaluated_intent_ids` arrays remain the detailed authority.

When proposed planned records are the reason evaluation is inactive, responses
also report `awaiting_review_count`, a stable
`proposed_intent_awaiting_review` reason, and a
`review_lifecycle_promotion` action. Promotion remains explicitly
human-controlled: `intent promotion` creates a read-only digest-bound review,
while `intent promote` refuses to write without confirmation of that exact
proposal.

## Brownfield example

An existing repository can plan only a new audit feature:

```jsonl
{"schema_version":"1.1","record_type":"planned_element","id":"plan:audit","provenance":"declared","name":"Audit trail","specificity":"capability","lifecycle":"accepted","realization":"unspecified"}
{"schema_version":"1.1","record_type":"planned_element","id":"plan:audit-writer","provenance":"declared","name":"Audit writer","specificity":"file","lifecycle":"accepted","realization":"expected","parent_id":"plan:audit","mappings":[{"id":"audit-writer-file","selector":{"kinds":["file"],"path_globs":["src/audit/writer.rs"]},"requirement":"required","cardinality":"one"}]}
```

The conceptual parent is retained without being marked missing. The file child
is missing until the scaffold contains that path, then becomes satisfied.

## Greenfield refinement example

A project can begin with conceptual `plan:api` and `plan:storage` elements and
a relationship between them. Later interactions add package, file, or function
children without changing the parent IDs. Superseding a decision adds a new
accepted record whose `supersedes` list references the old record; history is
not overwritten.

When the parent itself should become conforming from that refinement, opt into
composition explicitly:

```jsonl
{"schema_version":"1.1","record_type":"planned_element","id":"plan:audit","provenance":"declared","name":"Audit trail","specificity":"capability","lifecycle":"accepted","realization":"composed"}
{"schema_version":"1.1","record_type":"planned_element","id":"plan:audit-writer","provenance":"declared","name":"Audit writer","specificity":"file","lifecycle":"accepted","realization":"expected","parent_id":"plan:audit","mappings":[{"id":"writer-file","selector":{"kinds":["file"],"path_globs":["src/audit/writer.rs"]},"requirement":"required","cardinality":"one"}]}
```

The parent reports `resolution_status:"composed"`, a structured `composition`
breakdown of satisfied, missing, and indeterminate child IDs, and the observed
IDs contributed by its children. It never consults Goal fulfillment, Bead
closure, or other cross-domain state as architecture evidence.

## Explicit non-goals

The MVP does not provide probabilistic semantic matching, automatic plan
generation, automatic rewriting or acceptance of intent, completion
percentages, rename inference, or a requirement that every observed element be
planned. Interactive TUI plan editing is deferred; headless validation,
inspection, import, and upsert are sufficient for the first trial.

## Version compatibility

Specification 5.0 planned records use `elements.intent/3.0`. Schema `1.1` and
provider-native `elements.intent/2.0` remain readable migration inputs. The
`elements.intent/2.0` representation requires a stable Elements project
identity; v4 cutover records may additionally carry an exact migration witness.
The retained v4 source and deterministic migration report remain audit
evidence.

Migration into v5 must create retained revision identities and content
witnesses explicitly. It must not reinterpret legacy `one_or_more` mappings as
several primary realizations, discard prior lifecycle decisions, or infer
architecture conformance from Goal fulfillment or Bead status. Binaries
predating the v5 schema cannot read `elements.intent/3.0` planned records.
