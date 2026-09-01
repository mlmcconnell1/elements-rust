# Specification 8 conformance evidence

Status: executable conformance evidence for the current working-intent and
live-correspondence implementation.

The proof is deliberately split between pure evaluator tests, application
workflow tests, and transport tests. This keeps lifecycle, observation
coverage, structural roots, guardrails, and authority bytes as separate
assertions instead of reducing conformance to a single happy-path result.

Run the focused proof with:

```bash
cargo test -p elements-core correspondence_v8
cargo test -p elements-app as_built_working
cargo test -p elements-app working_intent
cargo test -p elements-app v8_reconciliation
cargo test -p elements-app operation_registry
cargo test -p elements-session-server --lib
cargo test -p elements-cli --bin elr
```

The full release gate remains the workspace commands in
[`docs/development.md`](../development.md).

## Required scenarios

| Specification section | Executable evidence |
| --- | --- |
| 15.1 Unaccepted brownfield work | `as_built_working::tests::derived_working_intent_can_be_edited_and_reconciled_without_acceptance`; `v8_reconciliation::tests::specification_8_scenarios_share_one_lifecycle_neutral_resolver` |
| 15.2 Unaccepted greenfield work | `as_built_working::tests::empty_repository_accepts_authored_working_intent_through_the_same_pipeline`; `v8_reconciliation::tests::reconciliation_covers_empty_and_partially_realized_greenfield_views`; the scenario matrix verifies empty → partial → complete progression |
| 15.3 Editing accepted intent | `v8_reconciliation::tests::accepted_base_overlay_and_pinned_history_select_the_exact_revision`; `working_intent::tests::working_edits_and_reads_leave_accepted_stores_byte_exact` |
| 15.4 Missing root | `intent_view::tests::missing_root_gets_deterministic_virtual_root`; `working_intent::tests::projection_exposes_virtual_structure_without_authored_root`; the scenario matrix checks deterministic virtual-root construction |
| 15.5 Localized incomplete coverage | `correspondence_v8::tests::exact_match_survives_unrelated_partial_coverage`; `correspondence_v8::tests::cardinality_and_coverage_matrix_is_independent_of_lifecycle`; the scenario matrix checks matched + unknown localization |
| 15.6 Optional acceptance | `intent_pinning::tests::pin_reproduces_without_acceptance_and_acceptance_preserves_pin_bytes`; `v8_reconciliation::tests::bundle_and_retained_checkpoint_preserve_unpinned_working_evidence`; `v8_reconciliation::tests::accepted_base_overlay_and_pinned_history_select_the_exact_revision` |

The application-level scenario matrix also proves that brownfield and
greenfield calls use the same bounded resolver and that changing only the
observation lifecycle flag does not alter the working lifecycle reported by a
result.

## Fifteen normative requirements

| # | Evidence |
| ---: | --- |
| 1 | `working_intent::tests::new_workspace_loads_without_accepted_authority`; `working_intent_workflow::tests::view_reads_working_intent_without_accepted_authority` |
| 2 | `correspondence_v8::tests::current_and_pinned_versions_report_exact_selected_content` |
| 3 | `correspondence_v8::tests::scoped_selector_intersects_planned_and_observed_scope_per_candidate` |
| 4 | `as_built_working::tests::derived_working_intent_can_be_edited_and_reconciled_without_acceptance` |
| 5 | `v8_reconciliation::tests::reconciliation_covers_empty_and_partially_realized_greenfield_views` |
| 6 | `correspondence_v8::tests::finding_matrix_is_lifecycle_neutral_for_working_and_accepted_content` |
| 7 | `correspondence_v8::tests::exact_match_survives_unrelated_partial_coverage` |
| 8 | `v8_reconciliation::tests::reconcile_bundle_visualization_and_explanation_do_not_write_intent_authority` |
| 9 | `v8_reconciliation::tests::accepted_base_overlay_and_pinned_history_select_the_exact_revision` |
| 10 | `v8_reconciliation::tests::specification_8_scenarios_share_one_lifecycle_neutral_resolver` |
| 11 | `intent_view::tests::missing_root_gets_deterministic_virtual_root` |
| 12 | `intent_view::tests::multiple_roots_and_disconnected_fragments_remain_evaluable`; `correspondence_v8::tests::ambiguous_root_binding_does_not_weaken_independent_exact_correspondence` |
| 13 | `as_built_working::tests::derivation_is_deterministic_and_only_explicit_save_writes_working_state`; `working_intent::tests::read_view_does_not_create_store`; `working_intent::tests::working_edits_and_reads_leave_accepted_stores_byte_exact` |
| 14 | `intent_pinning::tests::pin_reproduces_without_acceptance_and_acceptance_preserves_pin_bytes`; `working_intent_workflow::tests::view_reads_working_intent_without_accepted_authority`; `working_intent_workflow::tests::resolve_batch_operation_ignores_retained_unpinned_v7_without_mutating_it` |
| 15 | `guardrails_v8::tests::working_proposed_and_greenfield_facts_are_not_blocking_inputs`; `correspondence_v8::tests::application_preserves_hard_safety_under_informational_policy` |

## Capability and output contracts

The registry is the source of truth for all three transports. The following
tests keep the current-view-first operation family and versioned schemas
aligned:

- `operation_registry::tests::primary_capability_document_is_registry_derived_and_bounded`
- `operation_registry::tests::all_consumer_transports_and_required_operation_classes_are_present`
- `operation_registry::tests::lifecycle_policy_wire_schema_and_complete_snapshot_are_stable`
- `operation_registry::tests::specification_8_capabilities_match_the_canonical_workflow_contracts`
- `working_intent_workflow::tests::derive_request_carries_the_write_selector_and_preview_remains_write_free`
- `working_intent_workflow::tests::native_import_upsert_and_dry_run_are_atomic`
- `working_intent_workflow::tests::concurrent_distinct_mutations_are_serialized_without_lost_updates`
- `working_intent_workflow::tests::mutation_input_accepts_v8_shapes_and_rejects_legacy_records`
- `lifecycle_workflows::native_working_intent_mutations_cover_file_stdin_dry_run_and_atomic_failure`
- `main::tests::specification_8_cli_matches_canonical_view_and_derive_results`
- `tests::working_intent_session_matches_canonical_view_and_derive_results`
- `rosetta_provider::tests::working_intent_provider_matches_canonical_view_and_derive_results`

These assertions cover the canonical request/response schemas, derive
preview-versus-save mutability, v8 reconcile service binding, and serialized
CLI/session/provider parity. The language-neutral session fixture separately
enumerates all seven Specification 8 routes.

Native v8 working, imported, pinned, and accepted sources are the only active
intent authority. Populated v6 and v7 stores remain available only to explicit
legacy operations and are excluded from active view composition, resolution,
reconciliation, derivation, scaffold refresh, visualization, and explanation.
The negative workflow tests also verify that retained legacy bytes do not
change the native result. Pinning and acceptance are explicit operations with
separate witnesses.
