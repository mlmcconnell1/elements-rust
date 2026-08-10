# Specification 7: planned and resolved correspondence

Status: implemented MVP proposal for agent review. Specification 6 remains the
retained compatibility baseline while the broader multi-application v7 review
and migration are completed.

## Problem

Specification 6 correspondence is evidence bound to an observed Element state
and snapshot. It cannot describe a reviewed future realization before code
exists without weakening evidence fields or manufacturing an observed identity.
Agents rationalizing brownfield repositories need to state where a planned
Element should appear, repeatedly compare that expectation with current source,
and retain useful implementation guidance without turning prose into a
conformance rule.

## Records

`planned_correspondence` is prospective normative intent anchored to one stable planned
assertion. Its structured `match` alone selects observed candidates. The MVP
supports exactly one direct counterpart selected by exact normalized
repository-relative path, Element kind, and optional language.

```json
{
  "schema_version": "elements.planned-correspondence/1.0",
  "record_type": "planned_correspondence",
  "planned_correspondence_id": "planned-correspondence:account-service",
  "planned_assertion_id": "plan:account-service",
  "applicability": {"project_id": "project:service"},
  "match": {
    "element_kind": "file",
    "repo_relative_path": "src/domain/accounts/service.py",
    "language": "python"
  },
  "advisory": "Planned move of src/accounts.py."
}
```

`advisory` is optional, bounded nonblank text. The MVP content-witnesses the
complete planned input in its resolution and returns the advisory to agents, but never consults it for
candidate selection, state, cardinality, conformance, or fulfillment. Anything
required for conformance must be structured.

`resolved_correspondence` is derived evidence. Ordinary resolution is read-only
and ephemeral. It reports the planned identities, state, typed reason, ordered
observed candidates and their witnesses, the exact planned-input witness,
current snapshot when available, and
the unchanged advisory for orientation.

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
correspondence. It contains a stable `group_id`, a source path and match
anchor, and bounded `expected_output_paths`. A move has one expected output; a
split has at least two. The target `match.repo_relative_path` must be one of
those outputs. This identity is shared by the planned records for one split;
advisory prose is not used to infer it.

With current complete source coverage, resolution additionally reports:

- `misplaced` / `source_still_present` when the expected target is absent but
  the structured source anchor remains observed;
- `partially_realized` / `partially_realized_split` when a split has at least
  one other expected output observed but the requested output is absent.

The response echoes the transition and returns bounded `related_candidates`
with observed paths so agents can distinguish these findings from an ordinary
missing target. Without complete coverage, the result remains
`indeterminate`.

## Reviewed retention

Reviewed v7 revisions use a distinct append-only authority:
`.elements/elements.planned-correspondence.jsonl`. Review plans, decisions,
and application receipts live in the separate
`.elements/elements.planned-correspondence-decisions.jsonl` ledger. Neither
file is a v6 record stream, and applying a v7 revision never appends to
`.elements/elements.v6.jsonl`.

The reviewed lifecycle is:

1. `correspondence plan-planned` creates a write-free plan pinned to the v7
   store witness and exact next revision.
2. `correspondence approve-planned` appends an attributable accept, reject, or
   defer decision to the v7 review ledger.
3. `correspondence apply-planned` appends the accepted revision and an
   immutable receipt after compare-and-set validation.

Exact retries are idempotent. A revision is never overwritten; later changes
must name the immediate predecessor revision and its content witness. Resolving
one planned record remains read-only and ephemeral by default; retention of a
resolved result is a separate explicit workflow concern.

```bash
elements-rust scaffold --repo .
elements-rust correspondence resolve-planned \
  --input docs/examples/elements-lifecycle/planned-correspondence.json
```

Resolution requires no approval, retention, copied snapshot witness, or manual
candidate selection. Durable authoring and lifecycle mutation will use the
reviewed architecture gate after MVP dogfood; they must not make routine
resolution more burdensome.

## Version and migration boundary

These contracts are an additive Specification 7 surface. The MVP planned input
is not yet canonically retained; it becomes reviewed normative authority only
after the deferred decision-gate integration. Existing v6 records
and content witnesses remain byte-identical and readable. A v6 correspondence
is not reinterpreted as planned correspondence, and a planned correspondence is
not incomplete v6 evidence. Future canonical retention must advertise the new
record schemas independently, append revisions rather than rewrite history,
and define typed conflicts with explicit v6 correspondence and source-plane
placement.

Move, split, merge, identity-continuity, selector, cardinality beyond exactly
one, and reviewed durable-retention semantics are deferred until the exact-path
MVP is dogfooded. Advisory text may describe those possibilities but cannot
substitute for their future structured contracts.
