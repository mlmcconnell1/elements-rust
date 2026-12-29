# Operation-aware request-limit contract

Status: implementation contract for bounded request ingestion, 2026-08-28.

The registry is the source of truth for operation identity and the per-operation
input bound. `elr capabilities --detail expert` exposes the same values in the
`request_limits` document field and in each operation's
`input_limit_profile`. This document is the reader-migration inventory; it does
not claim that every reader has already been migrated.

## Policy

| Layer | Maximum | Applies to | Oversize result |
|---|---:|---|---|
| Default operation body | 4 MiB (4,194,304 bytes) | One JSON request supplied by a CLI file/stdin path or one session operation payload | `invalid_input`, code `input_too_large`, with `maximum_bytes` and `observed_bytes` when known |
| Intent-set plan body | 8 MiB (8,388,608 bytes) | `architecture.as_built.bootstrap.plan`, `architecture.intent_set.*`, and their direct CLI/session bindings | Same typed result; this is an operation-specific exception, not a new global default |
| Viewer-session frame | 16 MiB (16,777,216 bytes) | The complete `Content-Length` frame, including JSON-RPC envelope and operation payload | Transport invalid-data error before JSON decoding |
| Capability discovery response | 256 KiB (262,144 bytes) | The complete `elr capabilities` response | Internal bounded-discovery failure |

The 16 MiB frame ceiling is an outer transport limit. It does not grant an
operation a 16 MiB body. A valid session request must fit both its operation
profile and the frame. A direct CLI file and stdin have no outer frame, so the
operation limit is their first body bound. Flag-only commands have no JSON body;
their numeric flags retain their operation-specific item/output bounds.

For session operation requests, `observed_bytes` is the byte length of the
canonical `serde_json` re-encoding of the decoded `params` value. The server
counts serializer output directly without retaining a second complete buffer.
Consequently, source whitespace and object-member order do not affect the
measurement, and the count does not include the surrounding JSON-RPC envelope
or `Content-Length` headers. The outer frame limit still measures the complete
wire payload.

File and stdin inputs are mutually exclusive where the command accepts both.
Relative file paths are resolved from the command working directory. A file
reader must reject an oversized regular file before allocation when metadata
provides the size, and a stream/non-seekable reader must read at most
`maximum + 1` bytes before returning the typed oversize result. Session framing
must reject a frame above 16 MiB before allocating its payload. JSON decoding is
performed only after the applicable body bound succeeds.

## Registry matrix

The following rows enumerate every registered operation. `default` means the
4 MiB profile; `intent_set_plan` means the 8 MiB exception. The listed CLI
route is the canonical route where one exists. A blank CLI route means that the
operation is session/provider-only or is exposed through a parent command that
does not carry a JSON body itself.

| Operation ID | Profile | Direct CLI route | Session route |
|---|---|---|---|
| `architecture.as_built.bootstrap.plan` | intent_set_plan | `as-built-bootstrap-plan` | `architecture.as_built.bootstrap.plan` |
| `architecture.as_built.projection` | default | `as-built-projection` | `architecture.as_built.projection` |
| `architecture.assertion.list` | default | `assertion list` | `architecture.assertion.list` |
| `architecture.assertion.show` | default | `assertion show` | `architecture.assertion.show` |
| `architecture.correspondence.apply` | default | `correspondence apply` | — |
| `architecture.correspondence.approve` | default | `correspondence approve` | — |
| `architecture.correspondence.candidates` | default | `correspondence candidates` | — |
| `architecture.correspondence.list` | default | — | `architecture.correspondence.list` |
| `architecture.correspondence.plan` | default | `correspondence plan` | — |
| `architecture.correspondence.resolve` | default | `correspondence resolve` | `architecture.correspondence.resolve` |
| `architecture.correspondence.resolve_batch` | default | `correspondence resolve-batch` | `architecture.correspondence.resolve_batch` |
| `architecture.correspondence.resolve_planned` | default | `correspondence resolve-planned` | — |
| `architecture.correspondence.resolve_planned_batch` | default | `correspondence resolve-planned-batch` | — |
| `architecture.correspondence.supersede` | default | `correspondence supersede` | — |
| `architecture.doctor` | default | `doctor` | — |
| `architecture.explain` | default | `explain` | `architecture.explain` |
| `architecture.intent.accept` | default | `intent accept` | `architecture.intent.accept` |
| `architecture.intent.addition.apply` | default | `intent-addition-apply` | `architecture.intent.addition.apply` |
| `architecture.intent.addition.plan` | default | `intent-addition-plan` | `architecture.intent.addition.plan` |
| `architecture.intent.derive` | default | `intent derive` | `architecture.intent.derive` |
| `architecture.intent.export` | default | `intent export` | — |
| `architecture.intent.import` | default | `intent import` | — |
| `architecture.intent.pin` | default | `intent pin` | `architecture.intent.pin` |
| `architecture.intent.upsert` | default | `intent upsert` | — |
| `architecture.intent.view` | default | `intent view` | `architecture.intent.view` |
| `architecture.intent.withdrawal.apply` | default | `intent-withdrawal-apply` | `architecture.intent.withdrawal.apply` |
| `architecture.intent.withdrawal.candidates` | default | `intent-withdrawal-candidates` | — |
| `architecture.intent.withdrawal.plan` | default | `intent-withdrawal-plan` | `architecture.intent.withdrawal.plan` |
| `architecture.intent_set.add_root.plan` | intent_set_plan | `intent-set-add-root-plan` | `architecture.intent_set.add_root.plan` |
| `architecture.intent_set.replace.plan` | intent_set_plan | `intent-set-replace-plan` | `architecture.intent_set.replace.plan` |
| `architecture.intent_set.transaction.apply` | intent_set_plan | `intent-set-transaction-apply` | `architecture.intent_set.transaction.apply` |
| `architecture.intent_set.transaction.approve` | intent_set_plan | `intent-set-transaction-approve` | `architecture.intent_set.transaction.approve` |
| `architecture.intent_set.transaction.plan` | intent_set_plan | `intent-set-transaction-plan` | `architecture.intent_set.transaction.plan` |
| `architecture.lens.list` | default | — | `architecture.lens.list` |
| `architecture.mutation.apply` | default | `apply` | `architecture.mutation.apply` |
| `architecture.mutation.approve` | default | `approve` | `architecture.mutation.approve` |
| `architecture.mutation.batch.apply` | default | `batch-apply` | `architecture.mutation.batch.apply` |
| `architecture.mutation.batch.approve` | default | `batch-approve` | `architecture.mutation.batch.approve` |
| `architecture.mutation.batch.plan` | default | `batch-plan` | `architecture.mutation.batch.plan` |
| `architecture.mutation.plan` | default | `plan` | `architecture.mutation.plan` |
| `architecture.observation_coverage.list` | default | `query observation-coverage` | `architecture.observation_coverage.list` |
| `architecture.planned_correspondence.apply` | default | `correspondence apply-planned` | — |
| `architecture.planned_correspondence.approve` | default | `correspondence approve-planned` | — |
| `architecture.planned_correspondence.plan` | default | `correspondence plan-planned` | — |
| `architecture.planned_correspondence.template` | default | `correspondence planned-template` | — |
| `architecture.reconcile` | default | `reconcile` | `architecture.reconcile` |
| `architecture.reconciliation.checkpoint.list` | default | `checkpoint list` | `architecture.reconciliation.checkpoint.list` |
| `architecture.reconciliation.list` | default | `query reconciliation` | `architecture.reconciliation.list` |
| `architecture.relationship.list` | default | `relationship list` | — |
| `change.anchor.list` | default | — | `change.anchor.list` |
| `change.append` | default | `change append` | — |
| `change.correct` | default | `change correct` | — |
| `change.inspect` | default | `change inspect` | `change.inspect` |
| `change.invalidate` | default | `change invalidate` | — |
| `change.resolve` | default | `change resolve` | `change.resolve` |
| `change.supersede` | default | `change supersede` | — |
| `structural.current` | default | `current` | `structural.current` |
| `structural.cycles` | default | `cycles` | `structural.cycles` |
| `structural.freshness` | default | `scaffold status` | `structural.freshness` |
| `structural.graph` | default | `graph` | `structural.graph` |
| `structural.impact` | default | `impact` | `structural.impact` |
| `structural.layers` | default | `layers` | `structural.layers` |
| `structural.node` | default | `node` | `structural.node` |
| `structural.scaffold.check` | default | `scaffold check` | — |
| `structural.scaffold.refresh` | default | `scaffold refresh` | `structural.scaffold.refresh` |
| `structural.search` | default | `search` | `structural.search` |
| `structural.snapshot.list` | default | — | `structural.snapshot.list` |
| `structural.summary` | default | `summary` | `structural.summary` |
| `structural.type_uses` | default | `type-uses <ID> [--repo PATH] [--limit N]` | — |

Provider bindings use the same profile as their canonical operation but are not
CLI/session ingress paths. Compatibility aliases retain the profile of the
canonical operation and are listed only in expert capability discovery.

## Reader migration inventory

This is the implementation checklist for the bounded-ingestion beads. The
status is intentionally explicit because a capability advertisement is not
evidence that a particular reader enforces it yet.

| Reader | Input paths | Operations/families | Current status |
|---|---|---|---|
| `read_primary_workflow_request` in `crates/elements-cli/src/main.rs` | `--input PATH`, `--stdin` | strict `reconcile` and expert `explain` workflow requests | Enforces the 4 MiB default with a maximum-plus-one read and typed oversize details |
| `read_primary_gate_request` in `crates/elements-cli/src/main.rs` | `--input PATH`, `--stdin` | canonical architecture, correspondence, intent, change, review, and intent-set JSON requests | Enforces the profile selected by the operation ID before decoding |
| `read_primary_request_bytes` in `crates/elements-cli/src/main.rs` | `--input PATH`, `--stdin` | native working-intent import/upsert and primary architecture operations | Enforces the profile selected by the registered operation ID before decoding; canonical import uses `elements.working-intent.import.request/1.0` while the direct CLI also accepts documented bare-record conveniences |
| `read_mutation_input` in `crates/elements-cli/src/main.rs` | `--input PATH`, `--stdin`/`-` | enrichment import/upsert and change mutations | Enforces the operation profile before decoding; these families use the 4 MiB default |
| `read_migration_sources`, `read_review_decisions`, and reviewed-audit input | named file paths | v5/v6 migration and audit request inputs | Enforces the 4 MiB default per named input before decoding; aggregate multi-file quota semantics remain a separate concern |
| `intent_migration::prepare_records` | named legacy source path | v4 migration and migration-check source input | Enforces the 4 MiB default before parsing the legacy stream |
| `read_optional_bytes` in `crates/elements-cli/src/main.rs` and v6 migration destination reads | named repository artifact paths | existing migration targets and migration-link ledgers | Intentionally unbounded and excluded: these are pre-existing authorities/artifacts whose complete bytes are required for exact prefix/digest comparison, not request ingress |
| `read_frame` in `crates/elements-session-server/src/lib.rs` | framed stdin/stdout transport | every session operation | Enforces the 16 MiB outer frame and the operation-specific 4/8 MiB payload bound before dispatch |

All migrated request readers preserve not-found/I/O/invalid-input distinctions
and include `maximum_bytes` plus `observed_bytes` when the observed size is
known. Destination-artifact readers remain intentionally outside this request
contract because their complete bytes are needed for exact recovery checks.

## Verification

Registry unit tests assert that every descriptor's `maximum_input_bytes` agrees
with its `input_limit_profile`, that only the six intent-set/bootstrap plan
operations use the 8 MiB exception, and that the 16 MiB frame remains an outer
bound. Capability tests assert that the same contract is present in the wire
document. These tests catch contradictory registry advertisements; the reader
status table above records the enforcement boundary and the deliberately
excluded authority-artifact reads without changing the contract.
