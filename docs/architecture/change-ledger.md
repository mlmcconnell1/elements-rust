# Element change ledger

Elements owns the durable record of implementation changes represented by its
Element identities. The canonical project artifact is
`.elements/elements.changes.jsonl`. It is an append-only JSONL stream: accepted
records are never updated in place or removed.

## Record model

An `element_change` is an immutable, addressable record with revision `1`.
Legacy `elements.change/1.0` remains readable. Specification 5.0 writes
`elements.change/2.0`, which records:

- a stable `change_id`, action, reason, affected `element_ids`, and outcome;
- one exact immutable anchor per affected observed Element, pairing the required
  `observed_element_id` and `observed_state_witness` with
  `planned_element_id`, `planned_element_revision_id`, and
  `realization_binding_revision_id` when an applicable accepted primary binding
  existed;
- implementation artifacts or revisions;
- zero or more exact system-v4 `bead_refs`;
- provenance class, producer, timestamp, and applicability;
- explicit prior/replacement Element sets for native Element supersession; and
- explicit earlier change IDs for a revert.

Actions are `create`, `extend`, `modify`, `delete`, `revert`, and `supersede`.
Outcomes are `completed`, `partial`, `reverted`, `superseded`, `contradicted`,
and `no_longer_current`.

Every `managed` change must cite at least one Bead. Imported legacy state,
external automation, manual intervention, and unknown drift may omit Beads and
must identify the corresponding provenance instead of inventing a work item.
Local writes validate each Bead envelope but never require the Beads provider to
be available.

The three planned fields in an anchor are all present or all absent. An
observed-only tuple is valid for imported brownfield state, unmanaged drift, or
another implementation change with no applicable plan/binding. Amendments
cannot rewrite anchors. Deletes and Element supersessions retain witnessed
observed-state tombstones alongside the stable Element identities.

Specification 6.0 adds `elements.change/3.0` without changing the v5 tuple
shape or bytes. A v3 change uses four independent exact-revision collections:

- `affected_observed_targets` tags an observed `element` or `relationship` and
  retains at least one of its `before_state_witness` and
  `after_state_witness`;
- `planned_assertion_anchors` pins the stable identity, exact revision,
  content witness, and `node`, `relationship`, `placement`, or `cardinality`
  assertion kind;
- `correspondence_anchors` pins exact correspondence revisions and witnesses;
  and
- `reconciliation_anchors` pins exact reconciliation revisions and witnesses.

The observed targets are the architecture-change evidence. Planned,
correspondence, and reconciliation anchors state the exact retained decisions
and analyses the change addressed; they do not replace the observed evidence.
A v3 relationship-only change may have no `element_ids`, while every
Element-kind observed target must correspond exactly to `element_ids`. Creation
may omit the before witness and deletion may omit the after witness. Move,
rename, split, merge, and other transitions retain both sides whenever both
states exist.

Generalized anchors are not correctable. Corrections can change the same
interpretive fields as older entries while original and effective views retain
the exact anchor collections. A `staleness` amendment marks observation
evidence stale without deleting it. Invalidation and supersession likewise
preserve raw history, exact revision targets, and before/after tombstones.
`bead_refs` remain causal provenance; planned assertions'
`realization_work_refs` are advisory and are rejected as fields on a change
record. Local validation never consults Bead status or Goal assessment.

A `change_amendment` has its own stable ID and appends one of three
non-destructive interpretations:

- `correction` supplies corrected assertions while retaining original values;
- `invalidation` excludes the target from current architectural claims; or
- `staleness` marks its retained observation evidence as no longer current; or
- `supersession` identifies later change entries replacing the target's role.

Identity, producer, and original timestamp are not correctable. Replacement
changes must already exist, and supersession cycles are rejected.

## Commands

All mutations accept exactly one canonical JSON object via `--input` or
`--stdin`. Use `--dry-run` to replay and validate without writing.

After a durable mutation succeeds, its JSON response includes one
`goals_evidence_review` advisory with the exact immutable `change_id`. The CLI
also writes a human-readable reminder to stderr. This is guidance for callers
that already know the change advances a Goal; Elements does not inspect or
mutate Goals, and read-only commands, failures, and dry runs emit no reminder.

```text
elements-rust change append --input change.json
elements-rust change correct --input correction.json
elements-rust change invalidate --input invalidation.json
elements-rust change supersede --input supersession.json
elements-rust change inspect --id change:api:v1
elements-rust change inspect --element-id el:file-api
elements-rust capabilities
elements-rust change resolve
```

`change inspect` returns raw records in append order and separately returns the
effective corrected projection. Original completed, partial, contradicted,
invalidated, reverted, and superseded history therefore remains visible.
Protocol 1.1 clients may use capability-gated `view/elementChange` to resolve a
v2 record with its exact anchors, causal Bead references, lifecycle state,
original/effective records, and SHA-256 content witness.

## Exact resolution provider

`elements-rust capabilities` advertises the installed, read-only
`change.resolve` operation, its exact `elements.change-resolution/1.0`
contract, and the command suffix a client should invoke. Project identity comes
only from `.elements/elements.project.json`; the provider never guesses it from
a repository path.

`elements-rust change resolve` reads one immutable ledger snapshot and emits a
deterministically ordered response for Goals and other system-v4 consumers. It
does not refresh the ledger, contact Beads, regenerate architecture artifacts,
or write provider state. The response distinguishes:

- a current applicable change as `resolved` and `applicable`;
- a retained invalidated, reverted, or superseded identity as `tombstoned`;
- an explicitly non-applying current record as `resolved` and `inapplicable`;
- an uncertain applicability assertion as `indeterminate`;
- a change owned by another project through its explicit `project_id`; and
- a missing native identity by its absence from `changes`.

Snapshot freshness is explicit. The default is `current`; an operator relaying
cached or unverifiable bytes must select `--freshness stale` or
`--freshness indeterminate`. Goals treats either state conservatively rather
than accepting it as current evidence.

The current Goals CLI accepts an explicitly operator-wired provider snapshot
through standard input. This is a live handoff from Elements without granting
either process hidden write authority:

```bash
elements-rust change resolve \
  | goals-rust --output json --elements-response /dev/stdin capabilities
```

Goals consumes exactly the bytes produced for that invocation. A deployment
can replace the pipe with its own `LiveElementsProvider` callback while keeping
the same contract and read-only boundary.

## Preservation and tombstones

A delete action retains its affected Element identities as tombstones. An
Element supersession retains every prior identity plus its one-to-many or
many-to-one replacement set. Change-entry identities and their amendment history
remain addressable even after deletion, invalidation, reversion, or
supersession. No operation contacts another provider to cascade a mutation, and
Bead closure is never interpreted as proof that an Element change occurred.
