# Specification 6 implementation readiness

This document is the Elements-owned implementation evidence index for bead
`elements-rust-upgrade-spec-v6-xmz.11`. It maps the fourteen system acceptance
criteria in [Multi-Application System Specification 6.0, section
22](../../../geb_docs/multi-app-system-spec-v6.md#22-acceptance-criteria) and
the bead's six acceptance criteria to executable repository evidence.

The scope is deliberately narrower than a four-application acceptance report.
The tests below establish Elements schemas, retained histories, architecture
reconciliation, workflows, CLI/session adapters, and authority boundaries.
They do not establish Goals fulfillment, Beads work lifecycle, Rosetta
retrieval quality, Viewer usability, or successful dogfooding across the four
applications.

The consolidated executable matrix is
`crates/elements-app/tests/v6_system_conformance.rs`. Its single labeled test
runs `AC01` through `AC14` over committed fixtures and public schema, graph,
reconciliation, workflow, change, and migration APIs. The rows below link the
more focused tests that supply additional depth for each behavior.

## Evidence status vocabulary

- **Executable** means a named in-repository test or command directly exercises
  the Elements-owned behavior.
- **Boundary evidence** means Elements proves that it preserves another
  provider's reference while neither reading nor claiming that provider's
  authoritative state.
- **Deferred dogfood** means the criterion requires separately authorized
  observation or mutation in sibling applications or current repository data.
  Passing Elements tests is necessary but not sufficient.

## System acceptance criteria

| # | Acceptance scenario | Exact Elements evidence | Readiness interpretation |
|---:|---|---|---|
| 1 | A planned package retains one primary observed package while adding selected required children. | `crates/elements-core/src/planned_assertions.rs` — `node_realization_and_composition_closure_remain_independent_assertions`; `crates/elements-core/src/reconciliation_v6.rs` — `golden_inputs_produce_separate_local_and_aggregate_node_results`; fixture [`wire-contracts.jsonl`](../../testdata/specification-v6/wire-contracts.jsonl). | **Executable.** Direct realization and aggregate child conformance remain separate. |
| 2 | Extra observed functions remain allowed without synthetic planned records. | `crates/elements-app/src/workflow_v6.rs` — `concise_architecture_projection_preserves_every_open_world_distinction` asserts an unplanned observed row has no assertion and that the level-skip ellipsis has no observed record; `proposed_change_check_is_byte_for_byte_read_only_and_never_hard_gates`. | **Executable.** The projection labels exact observed records as unplanned and does not persist or synthesize planned records. |
| 3 | A planned function may be constrained beneath a codebase across unspecified package levels. | `crates/elements-core/src/reconciliation_v6.rs` — `placement_supports_direct_descendant_level_skips_and_intermediate_policies`; `crates/elements-core/src/planned_assertions.rs` — `relationship_and_level_skipping_targets_retain_typed_constraints_and_work_refs`; placement record in [`wire-contracts.jsonl`](../../testdata/specification-v6/wire-contracts.jsonl). | **Executable.** Descendant-path placement, allowed/prohibited intermediate kinds, and exact path witnesses are typed and reconciled. |
| 4 | One observed snapshot supports source, semantic, build, and dependency lenses without identity corruption. | `crates/elements-core/src/semantic_graph.rs` — `source_semantic_build_and_dependency_lenses_preserve_shared_identity`, `sparse_lens_participation_is_not_an_error`; `crates/elements-app/src/workflow_v6.rs` — `advertises_and_executes_all_eight_versioned_operations` includes `show_lens`. | **Executable.** Lens projections reuse stable observed identities. Viewer interaction with those lenses remains dogfood evidence. |
| 5 | An absent required relationship is `missing` only with sufficient coverage and otherwise `indeterminate`. | `crates/elements-schema/src/specification_v6.rs` — `absent_relationship_needs_coverage_before_missing`; `crates/elements-core/src/reconciliation_v6.rs` — `required_and_prohibited_relationships_respect_coverage_and_freshness`; coverage records in [`wire-contracts.jsonl`](../../testdata/specification-v6/wire-contracts.jsonl). | **Executable.** Negative conclusions require compatible complete coverage; incomplete or stale evidence degrades safely. |
| 6 | An observed prohibited relationship produces an explainable violation. | `crates/elements-core/src/reconciliation_v6.rs` — `required_and_prohibited_relationships_respect_coverage_and_freshness`; `crates/elements-app/src/workflow_v6.rs` — `advertises_and_executes_all_eight_versioned_operations` exercises `explain_violation`; prohibited assertion and observed relationship records in [`wire-contracts.jsonl`](../../testdata/specification-v6/wire-contracts.jsonl). | **Executable.** The finding retains assertion, relationship, endpoint, coverage, and input witnesses. |
| 7 | Planned and observed identities, revisions, witnesses, and applicability remain auditable. | `crates/elements-schema/src/specification_v6.rs` — `golden_witnesses_and_jsonl_round_trip_deterministically`; `crates/elements-core/src/correspondence.rs` — `history_is_contiguous_bounded_and_canonicalized`; `crates/elements-app/src/workflow_v6.rs` — `concise_and_expert_roles_share_authority_but_expert_preserves_trace`. | **Executable.** Canonical records and expert retrieval traces retain exact identities and witnesses. |
| 8 | Goal fulfillment, architecture conformance, Bead lifecycle, and Element-change evidence remain independent. | `crates/elements-schema/src/specification_v6.rs` — `foreign_authority_is_rejected_even_inside_namespaced_extensions`; `crates/elements-app/tests/change_provenance_conformance.rs` — `v4_reference_provenance_round_trips_offline_and_rejects_wrong_authority`; `crates/elements-app/src/workflow_v6.rs` — `advertises_and_executes_all_eight_versioned_operations` checks unsupported authority claims. | **Executable boundary evidence.** Elements retains typed references but cannot prove any foreign provider state. |
| 9 | A normal human workflow does not require manual graph construction or relationship-plane management. | `crates/elements-app/src/workflow_v6.rs` — `advertises_and_executes_all_eight_versioned_operations`, `concise_architecture_projection_preserves_every_open_world_distinction`; `crates/elements-session-server/src/lib.rs` — `protocol_v12_gates_and_delegates_all_v6_workflows_without_external_writes`. | **Partly executable, deferred dogfood.** Concise workflows and session methods exist; actual Viewer usability must be observed in a separately authorized cross-application run. |
| 10 | An agent can obtain a bounded change contract containing constraints, freedom, evidence, omissions, and validation. | `crates/elements-app/src/workflow_v6.rs` — `change_contract_pages_nested_sections_and_retains_v3_amendments`, `pages_are_hard_bounded_deterministic_and_stale_safe`; `crates/elements-cli/src/main.rs` — `robot_v6_workflow_is_typed_deterministic_bounded_and_foreign_write_free`. | **Executable.** Byte/token/item bounds and opaque continuation are enforced by the shared service and exposed by CLI/session adapters. |
| 11 | Experts can drill from summarized status to authoritative records and retrieval traces. | `crates/elements-app/src/workflow_v6.rs` — `concise_and_expert_roles_share_authority_but_expert_preserves_trace`, `concise_architecture_projection_remains_bounded_and_resumable`. | **Executable.** Expert detail returns exact records and retrieval traces while concise detail remains a bounded projection. |
| 12 | Retained v5 records and exact change anchors remain readable and recoverable after migration. | `crates/elements-app/src/compatibility_projection.rs` — `preserves_exact_v5_records_and_projects_only_conservative_semantics`, `retains_exact_change_anchors_and_reference_envelopes`, `projection_is_byte_read_only_and_idempotent`; `crates/elements-app/src/v6_migration.rs` — `apply_preserves_prefixes_is_partial_retryable_idempotent_and_recoverable`; fixtures [`migration-v5-intent.jsonl`](../../testdata/specification-v6/migration-v5-intent.jsonl) and [`change-anchors.jsonl`](../../testdata/specification-v6/change-anchors.jsonl). | **Executable on synthetic fixtures.** This is not evidence that current `.elements` data has been migrated. |
| 13 | Rosetta evaluation measures retrieval and decision support separately from edit correctness. | `crates/elements-app/src/workflow_v6.rs` — change contracts list `rosetta` as unavailable Elements authority, workflow authority excludes work execution and authorization, and `proposed_change_check_is_byte_for_byte_read_only_and_never_hard_gates`; `crates/elements-app/src/v6_migration.rs` records consumer capabilities as independently versioned. | **Boundary evidence only.** Elements proves that its retrieval projections and previews do not claim edit execution or correctness; Rosetta evaluation and edit-quality measurements are external and remain deferred. |
| 14 | Four-application dogfooding demonstrates reduced ambiguity without excessive routine overhead. | No Elements-only test can establish this outcome. The CLI and session surfaces provide inputs for the exercise, and the provider boundaries below constrain it. | **Deferred dogfood.** Requires separate authorization, identified versions of all four applications, captured observations, and provider-owned results. |

## Bead `.11` acceptance criteria

| AC | Required evidence | Exact repository evidence and command | Status boundary |
|---:|---|---|---|
| 1 | Fixtures cover every Elements-supplied Specification 6 scenario. | `crates/elements-app/tests/v6_system_conformance.rs`; the fourteen-row matrix above; [`wire-contracts.jsonl`](../../testdata/specification-v6/wire-contracts.jsonl); reconciliation, semantic-graph, workflow, and schema tests named above. Run `cargo test -p elements-app --test v6_system_conformance`, `cargo test -p elements-schema specification_v6`, `cargo test -p elements-core reconciliation_v6`, and `cargo test -p elements-app workflow_v6`. | Executable for Elements-owned behavior; criteria 9, 13, and 14 retain explicit cross-application work. |
| 2 | Synthetic mixed-stream migration proves preservation, recovery, idempotence, collision/tamper handling, old-reader compatibility, and paired negotiation. | `crates/elements-app/src/v6_migration.rs` — `dry_run_is_deterministic_accounts_every_record_and_maps_all_spec_rules`, `apply_preserves_prefixes_is_partial_retryable_idempotent_and_recoverable`, `stale_inputs_tampering_collisions_and_incompatible_provider_fail_stably`; `crates/elements-schema/src/change_ledger.rs` — `existing_v2_canonical_serialization_is_byte_stable_with_v3_installed`; `crates/elements-session-protocol/src/lib.rs` — `v12_negotiation_and_v6_capabilities_are_additive_and_independent`; `crates/elements-session-server/src/lib.rs` — `protocol_v12_gates_and_delegates_all_v6_workflows_without_external_writes`; [`viewer-session-v1.jsonl`](../../protocol/fixtures/viewer-session-v1.jsonl). | Executable on synthetic and retained fixtures; no current-data migration is implied. |
| 3 | Authority-boundary tests keep architecture, fulfillment, work lifecycle, changes, and retrieval independent. | Schema foreign-authority test, change-provenance conformance test, workflow authority assertions, and session `without_external_writes` test listed above. | Executable boundary evidence, not a claim about current Goals, Beads, or Rosetta state. |
| 4 | Full quality, compatibility, session, impact, and violation gates pass. | Use the release-head command ledger below. Each command's successful exit at the final commit is the evidence; this document does not substitute prose for an execution result. | Must be captured at the final landing commit. |
| 5 | Refresh deterministic scaffold facts without migrating or accepting current plans. | `elements-rust scaffold --repo . --out .elements/elements.scaffold.jsonl`, followed by the scaffold and architecture checks below. Scaffold generation records source architecture facts; it must not run either v6 migration apply or an architecture acceptance workflow. | Refresh after implementation sources settle. A stale-scaffold warning means this AC remains pending. |
| 6 | Close with implementation evidence and a separately authorized dogfood handoff. | This document is the evidence index and the handoff below names the authorization, provider, and data boundaries. | Implementation closure may cite this file; dogfood results must be recorded separately. |

## Release-head command ledger

Run these commands from the repository root against the exact commit proposed
for landing. Record the commit and exit results in the bead or CI; do not edit
this document to claim a result that was not observed.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
cargo build --workspace --all-features
tools/compat/verify-go-baseline.sh
tools/compat/check-conformance.sh
cargo test -p elements-session-protocol --all-features
cargo test -p elements-session-server --all-features
cargo run -p elements-cli -- --robot-impact --format json
cargo run -p elements-cli -- --robot-violations --format json
```

After all implementation source edits are final, refresh and verify the
generated scaffold separately:

```bash
cargo run -p elements-cli -- scaffold --repo . --out .elements/elements.scaffold.jsonl
cargo run -p elements-cli -- --robot-summary --scaffold-check=warn --format json
git diff --check
git status --short
```

Review the scaffold diff as generated architecture facts. Do not hand-edit
`.elements/elements.scaffold.jsonl` or `.elements/elements.registry.jsonl`.
Refreshing scaffold facts is not authorization to migrate, review, or accept
planned architecture.

## Safe synthetic dry-run commands

The following exercise discovery, the read-only workflow adapter, and migration
audit without targeting current `.elements` data. They use committed synthetic
fixtures and a new temporary directory. `migration-v6-audit` reads its target
and migration-ledger paths but does not append to them.

```bash
spec_v6_scratch="$(mktemp -d)"
printf '%s\n' \
  '{"schema_version":"elements.workflow/1.0","operation":"orient","page":{"limit":20,"max_bytes":65536,"max_tokens":16384}}' \
  > "$spec_v6_scratch/orient.json"
printf '%s\n' \
  '{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:spec-v6-readiness"}' \
  > "$spec_v6_scratch/elements.project.json"
: > "$spec_v6_scratch/elements.changes.jsonl"

cargo run -p elements-cli -- capabilities \
  --contract-version 6.0 \
  --project-metadata "$spec_v6_scratch/elements.project.json" \
  --change-ledger "$spec_v6_scratch/elements.changes.jsonl"

cargo run -p elements-cli -- \
  --robot-v6-workflow "$spec_v6_scratch/orient.json" \
  --v6-records testdata/specification-v6/wire-contracts.jsonl \
  --change-ledger testdata/specification-v6/change-anchors.jsonl \
  --format json

cargo run -p elements-cli -- intent migration-v6-audit \
  --intent-source testdata/specification-v6/migration-v5-intent.jsonl \
  --change-source testdata/specification-v6/change-anchors.jsonl \
  --target "$spec_v6_scratch/elements.v6.jsonl" \
  --migration-ledger "$spec_v6_scratch/migration-links.jsonl" \
  > "$spec_v6_scratch/migration-audit.json"
```

Do not replace the temporary target paths with `.elements` paths as an
incidental extension of this verification. Do not run
`intent migration-v6-apply` until the operator separately authorizes the exact
sources, destinations, reviewed audit, review decisions, and audit witness.

## Provider boundaries and dogfood handoff

Elements owns:

- v6 planned-architecture assertions and their retained revisions;
- observed semantic graph, relationship registry, lens, and coverage records;
- planned-to-observed correspondence and architecture reconciliation;
- immutable Element-change history and exact architecture anchors;
- read-only projections, explanations, change-contract source data, and
  append-only Elements migration destinations.

Elements does not own:

- Goal declaration, positive or negative intent, evidence, applicability, or
  fulfillment assessment;
- Bead priority, assignment, dependency, readiness, or lifecycle;
- Rosetta acquisition, retrieval evaluation, composed context, or claims about
  edit correctness;
- Viewer presentation behavior or a Viewer's independent capability/version
  declaration.

At this handoff:

1. Current repository `.elements` planned-architecture data has **not** been
   migrated, reviewed, or accepted by this readiness work.
2. No Specification 6 Goal fulfillment assessment has been derived or
   persisted. Code, tests, a closed Bead, architecture conformance, and an
   Element-change record are not substitutes for Goals evidence.
3. No current Goals, Beads, Rosetta, or Viewer state is asserted here. Typed
   references and capability envelopes are boundary evidence only.
4. Dogfood migration requires separate written authorization naming the exact
   repositories, source records, destination records, review authority,
   application versions, and recovery plan.
5. A later dogfood report should preserve each provider's native evidence,
   record unsupported or stale inputs, compare concise and expert retrieval,
   and measure retrieval/decision support separately from edit correctness.
   It should link this implementation evidence rather than rewriting it.

## Post-readiness dogfood migration (2026-07-28)

After the implementation handoff above, the operator separately reviewed and
accepted all 46 current planned Elements and authorized an append-only apply
from `.elements/elements.intent.jsonl` and
`.elements/elements.changes.jsonl` to:

- `.elements/elements.v6.jsonl`;
- `.elements/elements.v6.migration-links.jsonl`.

The reviewed audit witness was
`sha256:0c7f098642088f462272591eb50cf03c965e9154a724df1a3fcfed836d368055`.
Apply appended 46 native node assertions, 45 conservative descendant-path
placement assertions, and 91 exact migration links. A second apply appended
zero bytes and reported all 91 targets already applied.

The retained authorities remained unchanged:

- `.elements/elements.intent.jsonl`:
  `sha256:8a4041218487384688c710aa5d357f251e6a06f2fd3868923ad16b3fbca6e6cf`;
- `.elements/elements.changes.jsonl`:
  `sha256:35a16f20771c129b92c878e803c1614259fd0ebf32c24def6c450de24bf36e0a`.

The audit also retained 48 historical planned revisions and three exact
`elements.change/2.0` anchors. Thirty-four older intent relationships and ten
`elements.change/1.0` records remain readable only from their unchanged legacy
sources; no native v6 relationship or change semantics were fabricated for
them. Native workflow loading succeeds over the new authority, but
reconciliation remains indeterminate until separately witnessed observations,
coverage, and correspondence are supplied. No Goal fulfillment assessment was
derived or persisted from this migration.
