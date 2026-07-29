# Retired policy-governed automation design

Status: historical record. The generalized automation and organizational
governance surface was retired on 2026-07-29 under
`elements-rust-simplify-elements-structural-guardrails-zux.12`.

The deleted implementation modeled a transport-independent automation machine,
multi-actor delegation and replay reservation, policy/profile selection,
generalized risk classification, review quorums, executor recovery, decision
and receipt queries, and compensating reversals. Its CLI and session entry
points are no longer supported. The commands and wire contracts below describe
the retired design only; they are not current operating instructions.

Elements now retains only the architecture-owned mechanics implemented by the
local architecture decision gate: an exact content-addressed mutation plan,
one attributable local accept/reject/defer decision, append-only decision and
application records, compare-and-set application, and byte-identical retry.
Organizational identity, delegated authority, profiles, quorums, generalized
risk policy, general execution, and compensation remain outside the Elements
product boundary.

The historical detail below is retained for Git recovery and design provenance.

The retired implementation exposed one transport-independent automation
contract through the direct CLI and viewer session protocol. The CLI accepted
a strict JSON request from a file or standard input:

```bash
elements-rust automation capabilities
elements-rust automation execute --input request.json --repo .
elements-rust automation execute --stdin --repo . < request.json
```

The equivalent session surface was protocol 1.3 method `automation/execute`.
Both transports decoded and executed an `elements.automation_machine/1.0`
request. The CLI wrote one versioned success envelope to stdout and structured
errors to stderr; the session nested the same envelope under its revisioned
JSON-RPC result.

The design required callers to inspect `automation capabilities` at runtime.
Its operation IDs were:

| Purpose | Operation ID |
|---|---|
| List, show, and audit policy | `automation.policy.list`, `automation.policy.show`, `automation.policy.audit` |
| Add and supersede policy | `automation.policy.import`, `automation.policy.supersede` |
| Show and persist profile selection | `automation.profile.show`, `automation.profile.set` |
| Preview/apply and resume governed work | `automation.run`, `automation.run.resume` |
| Submit an exception review | `automation.exception.review` |
| Query decisions and receipts | `automation.decision.query`, `automation.receipt.query` |
| Preview and apply compensation | `automation.reversal.preview`, `automation.reversal.apply` |

The machine contract is strict: unknown fields, versions, and operation IDs
fail before execution. Requests are bounded to 4 MiB. List and query operations
have their own advertised item and byte limits and return opaque continuation
tokens where supported.

## Authority boundary and replay

Elements validates and records authority; it does not issue organizational
authority. Every governed write carries an externally asserted delegation with:

- the immutable delegation revision and its issuer assertion;
- exact current and expected delegation witnesses;
- a trusted external validation observation;
- subject, project, delegated role, permitted action classes, risk/impact
  limits, review controls, policy constraints, expiry, and revocation state;
- exact scope state and project-resolution facts for subordinate selectors;
- the external provider's observed set of consumed replay witnesses.

The preparation input is `request.delegation`. Dry-run validates it and returns
the exact canonical replay witness in
`data.review_context.replay_witness`. Dry-run does not reserve that witness.

Before any non-dry invocation, the external authority provider must:

1. observe the delegation head, validation, revocation/expiry state, scope
   resolutions, and consumed replay set again;
2. atomically reserve the dry-run replay witness for this run;
3. put that fresh observation in `request.apply_delegation`;
4. set
   `request.apply_delegation.reserved_replay_witness` to the exact returned
   replay witness.

The provider, not Elements, owns the durable reservation. A different or
missing reservation fails before mutation. The fresh apply observation is
revalidated against the exact prepared operation, policy, risk, roles, and
review evidence. Raw CLI use is therefore appropriate only when the caller can
perform this external observe-and-reserve step; copying the preparation
delegation without a real atomic reservation does not satisfy the operating
contract.

The external provider should make reservation retry semantics explicit. An
identical retry for the same `run_id` and replay witness may recover the
existing reservation; a different run must be rejected. Retain the reservation
with the decision/receipt audit trail so a process crash cannot make an applied
operation appear unused.

## Shipped profiles

With no repository selection, the fail-closed bootstrap profile is
`controlled`. A request may carry an exact invocation override, but invalid or
stale higher-precedence input does not fall through to a weaker profile.

| Profile | Routine handling | Review and role controls | Scope and limits | Appropriate use |
|---|---|---|---|---|
| `solo` | Automatic action | Same actor may approve and apply; review is after apply | Canonical any-scope selector; low risk; 256 affected Elements; evidence age 86,400 s; delegation lifetime 86,400 s | A single developer with one accountable external authority provider |
| `collaborative` | Checkpoint | Any reviewer before apply; self-approval disabled; self-application allowed | Repository paths `**`; low risk; 128 affected Elements; evidence age 3,600 s; delegation lifetime 28,800 s | A small team sharing review responsibility |
| `controlled` | Human decision | Reviewer and applier separated; all roles distinct; review before apply | Repository paths `src/**`; low risk; 64 affected Elements; evidence age 900 s; delegation lifetime 14,400 s | The default for ordinary governed repositories |
| `segregated` | Human decision | Two-reviewer quorum before apply; all roles distinct | Ownership `owner:architecture-governance`; low risk; 16 affected Elements; evidence age 300 s; delegation lifetime 3,600 s | Central architecture governance and high-assurance changes |

Every routine rule requires current architecture, change-contract, and
delegation evidence and requires reversal support. Mandatory risk triggers
route to the profile's human-decision exception rule rather than silently
weakening routine controls. Exception handling disables self-approval and
self-application; `segregated` raises its exception quorum to three.

### Minimal solo setup

1. Use `automation.policy.audit` to obtain the shipped profile definitions,
   policy revisions, and catalog witness.
2. Persist the `solo` target through `automation.profile.set`. The mutation is
   itself governed: dry-run it, review the exact plan, reserve replay
   externally, then apply with the plan witness.
3. Issue a project- and subject-bound external delegation with
   `self_approval:true`, `review_mode:"same_actor"`, the required action
   classes/scopes, and limits no broader than the selected policy.
4. Supply current architecture, change-contract, and delegation evidence for
   each run. Use a distinct external reservation even though proposer,
   reviewer, and applier may be the same actor.

Solo is not an authority bypass. Governance actions and mandatory risk
triggers still use the exception rule and require a reviewer distinct from the
proposer.

### Collaborative and controlled teams

For `collaborative`, identify an accountable proposer and at least one
attributed reviewer. The proposer cannot approve their own work. An applier may
also be the proposer only when both the policy and delegation permit
self-application.

For `controlled`, assign three distinct actors: proposer, reviewer, and
applier. The review must be complete before application and must satisfy both
the policy rule and delegation. Keep delegation scopes within `src/**`, or use
an explicitly reviewed custom policy instead of pretending a broader path is
covered.

### Segregated architecture governance

Use `segregated` when an architecture-governance owner controls application:

1. configure the typed scope resolver to return a current, unambiguous project
   binding for `owner:architecture-governance` and each subordinate planned
   Element, relationship, path, or canonical selector;
2. issue separate proposer, reviewer, and applier delegations;
3. collect two distinct routine approvals, or three for a mandatory exception;
4. keep evidence younger than five minutes and delegation lifetime at or below
   one hour;
5. require the external authority provider to reserve replay immediately
   before apply.

Unknown, stale, partial, ambiguous, or unsupported scope resolution fails
closed. Elements never infers ownership or project membership from a resource
name.

## Policy and profile lifecycle

Use `automation.policy.import` to append a complete custom
`AutomationPolicyRevision`. An import is additive: it does not replace the four
shipped definitions and does not select the new policy automatically. A
repository profile target must pin the exact selected profile definition and
every policy revision it uses.

Author narrow rules before broad ones conceptually, but rely on explicit
precedence and exact scope matching rather than JSON order. Declare action
classes, scopes, handling, risk/impact limits, evidence freshness and kinds,
review mode/timing/quorum, role separation, reversal requirement,
relationship-vocabulary authority, delegation lifetime, and a nonblank
rationale. Dry-run the import and review its catalog, source, head, plan, and
replay witnesses before apply.

Use `automation.policy.supersede` to append a lifecycle revision with target
`superseded`. Supply the exact current policy witness and immutable predecessor
metadata; never edit or delete an earlier policy record. A stale current-head
or source witness fails. After supersession, use `automation.policy.audit` and
`automation.profile.show` to confirm that no active profile target still pins
the superseded revision.

Use `automation.profile.set` for both persistent selection and reset mutations.
Profile history is append-only and compare-and-set protected. An invocation
override affects only that request; it does not rewrite repository selection.

## Dry-run, review, apply, and retry

The following sequence applies to `automation.run`,
`automation.policy.import`, `automation.policy.supersede`, and
`automation.profile.set`.

1. **Prepare.** Submit the complete request with `request.dry_run:true`,
   `request.expected_plan_witness:null`, no `apply_delegation`, and the current
   preparation delegation. Dry-run performs policy resolution, risk
   classification, delegation validation, decision-ledger construction,
   canonical workflow validation, and mutation preview without applying the
   target mutation.
2. **Read the review context.** Retain:

   ```text
   data.plan_witness
   data.review_context.risk_preflight_witness
   data.review_context.operation_witness
   data.review_context.decision_witness
   data.review_context.proposal_witness
   data.review_context.queue_group_id
   data.review_context.required_review
   data.review_context.decision_bundle
   data.review_context.replay_witness
   ```

3. **Review.** Delegation authority reviews and decision-ledger reviews bind
   different witnesses:
   - each `request.authority_reviews[]` is an `AutomationReview` whose
     `decision_witness` equals `risk_preflight_witness`;
   - each `request.reviews[]` is a `RecordedReview` whose nested
     `review.decision_witness` equals `proposal_witness`.

   Preserve reviewer identity, producer, time, decision, and rationale.
   `automation.exception.review` additionally requires the exact
   `queue_group_id`.
4. **Complete execution metadata.** Add the authorized applier and immutable
   receipt plan, including its decision-ledger mutation, relation,
   idempotency key, and rationale. Any change to roles, reviews, receipt,
   interaction, or mutation changes the sealed plan.
5. **Dry-run again.** Repeat dry-run with the complete reviewed request. Retain
   the new `plan_witness` and `replay_witness`; do not reuse witnesses from the
   unreviewed plan.
6. **Refresh and reserve authority.** Have the external provider observe
   delegation state again and atomically reserve that exact replay witness.
   Put the observation and reservation in `apply_delegation`.
7. **Apply.** Set `dry_run:false` and `expected_plan_witness` to the exact
   witness from step 5, then submit the same operation ID. Non-dry execution
   rejects a missing or changed plan witness, missing fresh apply delegation,
   or mismatched reservation before mutation.
8. **Inspect.** Query `automation.decision.query` and
   `automation.receipt.query`. Preserve the returned decision, receipt, and
   reversal witnesses with external reservation evidence.

Retry the byte-equivalent logical request with the same `run_id`, immutable
record identities, idempotency key, expected plan witness, and external
same-run reservation. The executor journal and append-only stores return the
settled result without duplicating the mutation. Use `automation.run.resume`
only with a durable plan witness from the interrupted run; resume does not
support dry-run.

## Reversal

A reversal is a reviewed compensating operation, not a file rollback.

1. Obtain the exact original decision-bundle and execution-receipt witnesses
   through the query operations.
2. Construct a governed compensation request with current applicability,
   policy, delegation, review, validation, mutation, and receipt inputs.
3. Call `automation.reversal.preview`. Review its dependency analysis,
   compensating plan, current-state witness, and `preview_witness`.
4. Call `automation.reversal.apply` first with `dry_run:true` and the exact
   `expected_preview_witness`.
5. Before non-dry apply, refresh the compensation's external delegation and
   reserve its exact replay witness in
   `compensation.apply_delegation.reserved_replay_witness`.
6. Submit `automation.reversal.apply` with `dry_run:false` and the unchanged
   preview witness.

The reversal ledger retains the original decision and receipt, compensation,
validation results, and optional Git advisory. Git text is advisory only; the
canonical compensation and witnessed repository state determine the outcome.

## Concise and expert views

Presentation never changes authority, classification, lifecycle, or stored
records. Use the same decision and receipt ledger with two projections:

- `projection:"redacted"` is the concise operational view. It retains stable
  record and decision handles, lifecycle/outcome, risk codes, and pagination
  without correlation-sensitive canonical content.
- `projection:"full"` is the expert audit view. It returns the canonical
  decision bundle or receipt, including profile resolution, classified leaves,
  evidence, review controls, actors, validations, and witnesses.

`request.focus` (`delivery`, `stewardship`, `investigation`, or `audit`) is also
presentation emphasis only. Do not interpret a concise focus or redacted query
as weaker governance.

Example query envelopes over the same ledger are:

```json
{"contract_version":"elements.automation_machine/1.0","request_id":"request:decisions-concise","operation_id":"automation.decision.query","query":{"project_id":"project:example","projection":"redacted","limit":50,"max_bytes":65536}}
```

```json
{"contract_version":"elements.automation_machine/1.0","request_id":"request:decisions-expert","operation_id":"automation.decision.query","query":{"project_id":"project:example","projection":"full","limit":50,"max_bytes":1048576}}
```

## Conformance and evidence matrix

These exact tests are the durable executable evidence for the operating model:

| Acceptance area | Exact test names |
|---|---|
| Four shipped profiles and routine/exception outcomes | `policy_catalog::tests::all_profiles_expand_completely_and_progress_controls_deterministically`; `risk_classification::tests::persisted_profiles_preserve_routine_controls_and_route_exceptions_to_humans` |
| Every mandatory risk trigger | `risk_classification::tests::mandatory_vocabulary_and_severity_map_are_exhaustive_and_stable`; `risk_classification::tests::every_mandatory_trigger_is_classified_from_typed_facts` |
| Solo approval and replay | `delegation_validation::tests::solo_self_approval_and_replay_are_exact`; `delegation_validation::tests::replay_scope_set_is_order_independent_and_rejects_duplicates` |
| Team scopes, review timing, and cross-scope resolution | `delegation_validation::tests::ownership_and_cross_scope_cases_are_table_driven`; `delegation_validation::tests::typed_scope_resolution_statuses_fail_closed`; `delegation_validation::tests::review_timing_distinguishes_before_and_after_apply_controls` |
| Controlled and segregated duties | `delegation_validation::tests::controlled_proposer_is_authorized_with_pending_review_requirement`; `delegation_validation::tests::segregated_duties_and_quorum_are_enforced`; `delegation_validation::tests::expiry_revocation_mismatch_underscope_and_limits_fail_stably` |
| Reviewed transport, fresh apply observation, reservation, and unchanged retry | `automation_machine::tests::reviewed_governed_preparation_binds_authority_and_ledger_reviews_separately` |
| Profile persistence and concurrent compare-and-set | `profile_selection::tests::set_reset_history_survives_restart_and_preserves_audit_witnesses`; `profile_selection::tests::apply_holds_lock_and_concurrent_cas_has_one_winner` |
| Custom policy and lifecycle retention | `policy_catalog::tests::custom_policy_addition_preserves_every_builtin_definition_and_revision`; `policy_catalog::tests::lifecycle_changes_append_attributed_exact_history_and_reject_stale_cas`; `policy_catalog_store::tests::retained_transition_reconstructs_the_exact_preview_after_later_appends` |
| Complete dogfood write, cancellation, resume, receipt, validation, retry, and reviewed reversal | `automation_executor::tests::automatic_run_cancels_resumes_receipts_and_retries_unchanged`; `automation_dogfood_conformance::public_machine_dogfood_run_is_auditable_retriable_and_reviewedly_reversible` |

Run a focused entry with:

```bash
cargo test -p elements-app \
  automation_machine::tests::reviewed_governed_preparation_binds_authority_and_ledger_reviews_separately
```

Run the complete application evidence set with:

```bash
cargo test -p elements-app
```
