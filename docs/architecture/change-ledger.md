# Element change ledger

Elements owns the durable record of implementation changes represented by its
Element identities. The canonical project artifact is
`.elements/elements.changes.jsonl`. It is an append-only JSONL stream: accepted
records are never updated in place or removed.

## Record model

An `element_change` is an immutable, addressable record with schema version
`elements.change/1.0` and revision `1`. It records:

- a stable `change_id`, action, reason, affected `element_ids`, and outcome;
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

A `change_amendment` has its own stable ID and appends one of three
non-destructive interpretations:

- `correction` supplies corrected assertions while retaining original values;
- `invalidation` excludes the target from current architectural claims; or
- `supersession` identifies later change entries replacing the target's role.

Identity, producer, and original timestamp are not correctable. Replacement
changes must already exist, and supersession cycles are rejected.

## Commands

All mutations accept exactly one canonical JSON object via `--input` or
`--stdin`. Use `--dry-run` to replay and validate without writing.

```text
elements-rust change append --input change.json
elements-rust change correct --input correction.json
elements-rust change invalidate --input invalidation.json
elements-rust change supersede --input supersession.json
elements-rust change inspect --id change:api:v1
elements-rust change inspect --element-id el:file-api
```

`change inspect` returns raw records in append order and separately returns the
effective corrected projection. Original completed, partial, contradicted,
invalidated, reverted, and superseded history therefore remains visible.

## Preservation and tombstones

A delete action retains its affected Element identities as tombstones. An
Element supersession retains every prior identity plus its one-to-many or
many-to-one replacement set. Change-entry identities and their amendment history
remain addressable even after deletion, invalidation, reversion, or
supersession. No operation contacts another provider to cascade a mutation, and
Bead closure is never interpreted as proof that an Element change occurred.
