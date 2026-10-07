# Elements product boundary and simplification baseline

Status: implementation decision for
`elements-rust-simplify-elements-structural-guardrails-zux`.

Review provenance: the repository owner authored the epic boundary and on
2026-07-29 authorized completion of every child except destructive retirement.
Codex recorded this inventory from that accepted boundary. Later on 2026-07-29,
the owner explicitly authorized the exact 21-file retirement set recorded
below. That authorization did not extend to any other file, directory, or
stored lineage.

Baseline commit: `750cc38cd671e1d2ec7b77dbe12e307ce501dbf9`
(`2026-07-29T15:50:30Z`).

## Decision

The authored flow is **Goals -> Elements -> Beads**:

- Goals owns desired functionality, positive and negative intent, acceptance
  criteria, evidence, applicability, and fulfillment assessment.
- Elements owns reviewed architecture, deterministic observations of repository
  structure, structural identity, reconciliation, architectural drift, and
  immutable Element-change provenance.
- Beads owns realization work: priority, assignment, dependencies, readiness,
  progress, and closure.
- Rosetta is the parallel read-only composition layer. It reads Goals, Elements,
  and Beads to orient an agent and decide what is relevant. It does not become an
  authority for any of those providers.

Elements answers structural questions about explicit anchors selected by a user,
agent, or Rosetta. An anchor is an exact Element ID, repository path, symbol
locator, accepted planned-assertion ID, or witnessed change ID. Literal search
may return bounded candidates, but task prose does not select nodes, alter
traversal, rank architecture as task-relevant, or suppress results.

Elements does not own or infer:

- natural-language task interpretation or cross-provider orientation;
- Goal satisfaction or fulfillment;
- Bead scheduling, dependency state, assignment, or completion;
- source editing or general agent execution;
- organizational identity, delegation, authorization profiles, quorums, or
  generalized risk policy.

The architecture model is open-world. The absence of a planned assertion does
not prohibit an observed structure. A missing relationship or element is a
violation only when an accepted assertion requires it and the relevant observed
coverage and freshness are sufficient for a negative conclusion. Otherwise the
result is unplanned, unavailable, stale, unknown, or indeterminate as
appropriate.

A Bead may implement an architectural choice but may not silently make one. If
realization work discovers a material architectural choice that is not fixed by
an accepted assertion, the agent pauses that part of the work,
creates an exact bounded architecture plan, retains that plan as append-only
review evidence, obtains a digest-bound review, and only then applies the
Elements-owned record mutation. Goals and Beads are not changed by that review.

## Target product surface

The primary CLI is a conventional repository-discovering verb grammar:

| Verb | Elements-owned result |
| --- | --- |
| `summary` | bounded repository structural summary |
| `node <ID_OR_PATH>` | one exact structural identity and its concise facts |
| `search <LITERAL>` | bounded literal candidates; never task interpretation |
| `graph <ID_OR_PATH>` | bounded neighborhood from an exact anchor |
| `cycles` | structural cycles |
| `layers` | layer relationships and violations |
| `impact` | witnessed working-tree or revision impact |
| `plan` | accepted planned architecture and exact retained mutation previews; `--ephemeral` is write-free |
| `reconcile` | the single v6 planned/observed evaluation; bare mode is write-free, while `--explainable` or `--bundle <PATH>` explicitly writes ephemeral evidence |
| `explain <ID>` | exact witnesses and diagnostic detail from retained authority, or from one explicitly selected `--from <BUNDLE>` authority |
| `scaffold` | explicit deterministic refresh/check |
| `approve` / `apply` | local digest-bound architecture decision gate |

Bare `reconcile` derives stable project applicability from
`.elements/elements.project.json`, defaults the conventional semantic plane,
uses the current content-derived structural snapshot, and records the
evaluation clock automatically. It writes no repository, temporary, or cache
artifact and does not retain the generated reconciliation revisions.
`explain` takes its exact reconciliation revision as the positional `<ID>` and
uses retained v6 records by default. Strict `elements.workflow/2.0` input
remains an expert override for both verbs.

An ordinary reconcile-to-explain workflow explicitly creates and selects one
self-contained ephemeral authority:

```bash
elements-rust reconcile --explainable >reconcile.json
BUNDLE_PATH=$(jq -r '.bundle.path' reconcile.json)
REVISION_ID=$(jq -r \
  '.items[] | select(.kind == "reconciliation_projection") | .value.record.revision_id' \
  reconcile.json | head -n 1)
elements-rust explain "$REVISION_ID" --from "$BUNDLE_PATH"
```

For caller-controlled placement, `reconcile --bundle <NEW_PATH>` exclusively
creates the specified absent file. Both modes report the bundle path, run
identity, and content witness. The bundle is schema-versioned,
integrity-checked, temporary non-canonical evidence. It is never located by
scanning temporary storage or by reconciliation revision ID, never mixed with
current repository records, never automatically deleted or promoted, and never
used as a durable Element-change anchor. Durable reconciliation retention is a
separate future capability. `explain --from` conflicts with every repository,
inline, or strict-request authority option so the selected bundle remains the
only explanation authority.

Capability discovery, long-lived sessions, and the Rosetta provider negotiate
the same typed operation registry used by these verbs. Transport code parses,
frames, renders, and manages lifecycle; application services own behavior.
Compatibility spellings may temporarily map to registered operations, but they
are hidden, deprecated, and cannot change semantics.

Default responses contain answer-bearing IDs, paths, kinds, states,
relationships, short reasons, bounds, omissions, continuation, authority, and
freshness. `--evidence` and `explain` add exact witnesses, provenance, coverage,
and diagnostics over the same authoritative result identities.

Reads detect freshness and never write. A stale snapshot may be served only
with an explicit stable stale state and warning. Persistent refresh is an
explicit `scaffold` action.

## Current CLI and transport inventory

The classification below covers every public surface at the baseline commit.
“Replace” means retain the owned behavior through the target operation registry,
not retain the current spelling or dispatch path.

| Current surface | Baseline operations | Classification and target | Child |
| --- | --- | --- | --- |
| top-level `scaffold` | generate, `--check` | **retain** as explicit `scaffold`; add conventional discovery and stable freshness output | `.4`, `.6` |
| top-level `capabilities` | retained v1 and native v6 manifests | **replace** with registry-derived provider negotiation; preserve compatible version responses during cutover | `.3`, `.7` |
| top-level `change` | `inspect`, `resolve`, `append`, `correct`, `invalidate`, `supersede` | **retain** immutable provenance services; expose reads and canonical mutations through the registry | `.3`, `.7` |
| top-level `intent` | `view`, `derive`, `pin`, `accept`, `import`, `upsert` | **retain as the native v8 working-intent workflow**; the old planned-assertion, bootstrap, and migration routes remain explicit recovery/audit operations only | `.8`-`.10`, `.12` |
| top-level `automation` | `capabilities`, `execute` | **retire** generalized governance and agent-execution framing after the local decision gate is verified | `.8`, `.12` |
| top-level `enrich` | `request`, `pending`, `audit`, `import`, `upsert`, `progress`, `reconciliation`, `freshness` | **retain as a first-class CLI family** while direct annotation evidence remains supported; keep annotations separate from generated structure and planned architecture | `.6`, `.9`, `.10`, `.12` |
| top-level `merge` | presentation JSONL export | **compatibility-only**; not a primary structural or provider contract | `.12` |
| top-level `session` | framed viewer server | **replace** its parallel method manifest and dispatch with registry-backed negotiation/handlers; retain the lifecycle transport | `.3`, `.7`, `.12` |
| robot reads | `help`, `summary`, `node`, `search`, `graph`, `cycles`, `hotspots`, `layers`, `violations`, `topo-sort`, `shortest-path`, `diff`, `progress`, `rollup`, `impact` | **replace** retained structural behavior with primary verbs; callable `--robot-*` parsing is retired, while hidden deprecated registry mappings remain recovery metadata pending demonstrated consumer migration | `.3`-`.6`, `.12` |
| robot planned reads | `plan`, `plan-node`, `reconcile` | **replace** with native v8 working-intent view, correspondence resolution, and reconciliation | `.3`, `.4`, `.9` |
| robot workflow | `v6-workflow` and its `orient`, `propose_architecture`, `review_architecture_proposal`, `get_change_contract`, `check_proposed_change`, `reconcile`, `explain_violation`, `show_lens` operations | **replace** structural and architecture-review operations through the registry; retire task-bearing orientation/change-contract and general edit-check semantics | `.3`, `.7`-`.9`, `.12` |
| robot context | ranked `context <QUERY_OR_ELEMENT>` | **retire** natural-language selection and relevance ranking; exact-anchor graph behavior moves to `graph` | `.4`, `.12` |

Where a family contains different outcomes, the exact leaf classification is:

| Leaf operations | Classification |
| --- | --- |
| `intent validate`, `import`, `upsert`, and `view --working-intent` | **retain** as native v8 working-intent validation/read/mutation services |
| legacy `intent view` without `--working-intent` | **compatibility-only** retained planned-intent read path |
| `intent resolve` | **compatibility-only** legacy planned-element provider |
| `intent mapping` | **retire** heuristic observed-to-plan suggestion |
| `intent promotion`, `promote` | **replace** with decision-gate plan/approve/apply |
| `intent migrate-v4`, `migration-check`, `migration-audit-v5` | **compatibility-only** exact recovery/audit |
| `intent migration-v6-audit`, `migration-v6-apply` | **compatibility-only** explicit audit/recovery of retained legacy records; never a native v8 authority or migration prerequisite |
| `enrich request`, `pending`, `progress` | **retain** as direct annotation selection and authoring support |
| `enrich audit`, `freshness` | **retain** as explicit annotation-coverage and freshness views |
| `enrich import`, `upsert` | **retain** as validated direct annotation-sidecar mutations |
| `enrich reconciliation` | **retain** as the annotation-aware compatibility view over the single evaluator |
| former `enrich policy` | **retired**; parallel generalized policy evaluation is not callable or advertised |
| robot `help` | **replace** with registry-derived capability discovery |
| robot `summary`, `node`, `search`, `graph`, `cycles`, `layers`, `impact`, `plan`, `plan-node`, `reconcile` | **replace** with the same-named primary verb or its mode |
| robot `hotspots`, `topo-sort`, `shortest-path` | **compatibility-only** graph analysis modes during cutover; absorb under `graph` before retirement |
| robot `diff`, `progress`, `rollup` | **compatibility-only** summary/impact projections during cutover; absorb under `summary` or `impact` before retirement |
| robot `violations` | **replace** with `layers` and v6 `reconcile` result modes |
| robot `context` | **retire** |
| robot v6 `orient`, `get_change_contract`, `check_proposed_change` | **retire** task orientation and general edit/execution semantics |
| robot v6 `propose_architecture`, `review_architecture_proposal` | **compatibility-only** explicit legacy review routes; native changes use v8 intent and review operations |
| robot v6 `reconcile`, `explain_violation`, `show_lens` | **compatibility-only** explicit legacy projections; native behavior uses v8 view, correspondence, and reconcile |

The session protocol currently publishes 32 method constants: lifecycle methods (`initialize`,
`session/open`, `session/refresh`, cancellation, shutdown, and exit), view
methods (`hierarchy`, `node`, `planHierarchy`, `planNode`, `elementChange`,
`graph`, `graphPath`, `search`, `filters`, and `provenance`), analysis methods
(`cycles`, `hotspots`, `layers`, `impact`, `policyViolations`, `reconcile`, and
`planMigrationAudit`), eight v6 workflow methods, and
`automation/execute`. Lifecycle framing is retained. Structural and v6
architecture methods are replaced by registry-backed handlers.
`policyViolations`, task-bearing workflow methods, and automation execution are
retired after replacement verification.

The session leaf classification is:

| Protocol surface | Classification |
| --- | --- |
| requests `initialize`, `session/open`, `session/refresh`, `shutdown`; client notifications `$/cancelRequest`, `exit` | **retain** transport lifecycle |
| view requests `hierarchy`, `node`, `planHierarchy`, `planNode`, `elementChange`, `graph`, `graphPath`, `search`, `filters`, `provenance` | **replace** with registry-backed structural/provenance operations |
| analysis requests `cycles`, `hotspots`, `layers`, `impact`, `reconcile` | **replace** with registry-backed operations |
| analysis request `policyViolations` | **retire** generalized policy |
| analysis request `planMigrationAudit` | **compatibility-only** migration audit |
| v6 requests `proposeArchitecture`, `reviewArchitectureProposal`, `reconcile`, `explainViolation`, `showLens` | **replace** with decision-gate/v6 registry operations |
| v6 requests `orient`, `getChangeContract`, `checkProposedChange` | **retire** |
| request `automation/execute` | **retire** |
| events `initializationProgress`, `progress`, `modelChanged`, `freshnessChanged`, `diagnostics`, `reconciliationChanged`, `refreshComplete` | **retain** transport observation |
| event `policyChanged` | **retire** |

The source declares 30 request methods, two client notifications, and eight
server events. These counts are deliberately separated from negotiated
capability booleans.

The current provider manifests advertise:

- v1 exact reads: `change.resolve` and `planned_element.resolve`;
- v6 record reads: change anchors, correspondence, lenses, observation
  coverage, planned assertions, reconciliation, relationships, and semantic
  graph;
- v6 migration audit/apply; and
- all eight v6 workflow operations.

Exact change provenance and retained structural/v6 reads remain. Planned
architecture resolves through the one v6 evaluator. Migration is
compatibility-only. Task-bearing workflows are not part of the Rosetta-facing
Elements provider.

The exact provider classification is:

| Provider operations | Classification |
| --- | --- |
| v1 `change.resolve` | **retain** |
| v1 `planned_element.resolve` | **compatibility-only** |
| v6 `change_anchor.records`, `correspondence.records`, `lens_registry.records`, `observation_coverage.records`, `planned_assertion.records`, `reconciliation.records`, `relationship_registry.records`, `semantic_graph.records` | **retain** |
| v6 `legacy.planned_element.resolve` | **compatibility-only** |
| v6 `migration.audit`, `migration.apply` | **compatibility-only** after current v6 convergence |
| v6 `workflow.propose_architecture`, `workflow.review_architecture_proposal`, `workflow.reconcile`, `workflow.explain_violation`, `workflow.show_lens` | **replace** with registry-backed gate/v6 operations |
| v6 `workflow.orient`, `workflow.get_change_contract`, `workflow.check_proposed_change` | **retire** |

The generalized automation manifest separately advertises 14 operations:
decision and receipt queries; policy list/show/audit/import/supersede; profile
show/set; exception review; run/resume; and reversal preview/apply. Its model
includes organization-oriented actors and roles, shipped/custom policies,
profiles, action/risk taxonomies, review timing and quorum-like role separation,
external delegation validation, replay reservation, executor recovery, receipts,
and compensating reversals. These concepts are **retire** scope for `.8`/`.12`;
only the local exact-plan, source-witness, attributable decision, append-only
receipt, compare-and-set, and idempotent-retry mechanics are retained in the
architecture decision gate.

The baseline also has five explicit v5/v6 overlaps:

| Parallel lineage | Classification |
| --- | --- |
| `elements.intent/3.0` revisions in `elements.intent.jsonl` vs `elements.intent/4.0` assertions in `elements.v6.jsonl` | **migrate** authored semantics to v6 while preserving exact v5 bytes |
| robot `plan`/`plan-node`/`reconcile` v5 evaluator vs v6 workflow projections | **replace** both presentations with one v6 evaluator |
| legacy session planned views and migration audit vs native v8 operation negotiation | **compatibility-only** legacy routes; **retain** native v8 discovery |
| provider `planned_element.resolve`/`legacy.planned_element.resolve` vs native planned assertion/reconciliation records | **compatibility-only** legacy resolve; **retain** native v6 reads |
| v5/v6 migration links and exact v2/v3 change anchors | **retain** immutable recovery/provenance until audited retirement |

No command may present the v5 and v6 evaluators as competing current answers.

## Current storage inventory

The canonical storage manifest (`elements.storage_manifest/1.1`) assigns every
retained artifact exactly one of five authority roles. Provider discovery may
publish the canonical paths from this manifest; it must not publish
compatibility lineages as normal workflow inputs. Local repository policy
artifacts such as `.elements/.gitignore` are listed separately in
`local_policies`; they control local Git behavior and carry no architecture
authority.

| Canonical role | Authority and mutation rule |
| --- | --- |
| authored/retained architecture | Stable project identity and reviewed native v6 architecture. Authored annotations and layer constraints remain exact separate inputs until semantic and provenance migration is lossless. |
| working operational intent | Mutable working intent for live views; it is never accepted as architecture authority. |
| persistent structural identity | Registry IDs, current locators, fingerprints, and rename/move aliases. This role is persistent and cannot be regenerated from one observed snapshot. |
| regenerable observed facts | Deterministic scaffold and replacement observed-fact projections. Only explicit refresh writes this role. |
| append-only history | Element changes/amendments, local architecture plans/decisions/receipts, and migration links. Later results append; they do not rewrite prior evidence. |

The read-only `storage_roles::audit_storage` service witnesses every present
artifact, validates canonical formats, reports annotations that must remain
separate, checks registry alias continuity, and distinguishes canonical
readiness from compatibility archival readiness. Archival remains blocked
until all named consumers provide exact evidence for the same five-role
manifest. The audit never moves, deletes, rewrites, or regenerates an artifact.

| Artifact at baseline | Current purpose | Classification and target role | Child |
| --- | --- | --- | --- |
| `.elements/elements.project.json` | stable Elements project identity | **retain**, authored/retained | `.7`, `.10` |
| `.elements/elements.annotations.jsonl` | authored semantic annotations | **migrate**, authored/retained; preserve provenance until lossless v6 representation is proven | `.10` |
| `.elements/elements.intent.jsonl` | current v5 planned revisions | **migrate**, authored/retained v6 assertions; compatibility-read exact bytes | `.9`, `.10` |
| `.elements/elements.v6.jsonl` | mixed retained/native v6 records | **retain**, authored/retained canonical architecture | `.7`, `.9`, `.10` |
| `.elements/elements.registry.jsonl` | stable observed identity registry | **retain**, persistent structural identity; never regenerate from one snapshot | `.10` |
| `.elements/elements.scaffold.jsonl` | extracted observed structure | **retain**, regenerable observed facts | `.6`, `.10` |
| `.elements/elements.observations.jsonl` | typed v6 elements, relationships, definitions, lenses, and coverage from the same scaffold extraction | **retain**, canonical regenerable observed facts; explicit scaffold refresh only | `.10` |
| `.elements/elements.changes.jsonl` | immutable Element changes/amendments | **retain**, append-only history | `.7`, `.10` |
| `.elements/elements.v6.migration-links.jsonl` | v5-to-v6 migration provenance | **retain as migration history** until audited compaction is separately approved; append-only history | `.9`, `.10`, `.12` |
| `.elements/elements.intent.migration.json` | v1/v4 migration audit report | **compatibility-only**, deterministic recovery/audit lineage | `.10`, `.12` |
| `.elements/elements.intent.v1.jsonl` | exact legacy intent bytes | **compatibility-only**, recovery lineage | `.10`, `.12` |
| `.elements/elements.intent.v4-v5-source.jsonl` | exact retained v4/v5 migration source | **compatibility-only**, recovery lineage | `.9`, `.10`, `.12` |

The compatibility rows above remain migration-check readable and
content-witnessed. Their presence does not create a second current architecture
or reconciliation authority. Authored annotations, `layers.yaml`, and retained
assessment provenance are not archive candidates merely because the canonical
v6 store exists; their exact source bytes remain in the authored/history role
until a lossless native mapping is independently proven.

Runtime defaults not currently tracked in this repository are classified too:

| Runtime default | Classification |
| --- | --- |
| `.elements/elements.semantic-scaffold.jsonl` | **compatibility-only** observed-fact predecessor; not refreshed or discovered conventionally and not promoted or retired without separate evidence (`.10`, `.12`) |
| `.elements/elements.assessments.jsonl` | **migrate** retained architecture-local assessment provenance; it must not become Goal fulfillment (`.10`) |
| `.elements/layers.yaml` | **migrate** authored layer constraints into the canonical retained role (`.10`) |
| `.elements/elements.merged.jsonl` | **compatibility-only** presentation export; never an authority (`.10`, `.12`) |
| `.elements/elements.automation-decisions.jsonl` | **migrate** only accepted architecture decision/receipt history; generalized bundles are compatibility-only (`.8`, `.10`, `.12`) |
| `.elements/elements.automation-policies.jsonl` | **retire** after decision-gate replacement (`.8`, `.12`) |
| `.elements/elements.automation-profile-selection.jsonl` | **retire** after decision-gate replacement (`.8`, `.12`) |
| `.elements/elements.automation-executor.jsonl` | **retire** generalized executor recovery (`.8`, `.12`) |
| `.elements/elements.automation-reversals.jsonl` | **retire** generalized compensation workflow (`.8`, `.12`) |
| `.elements/elements.automation-reversal-executor.jsonl` | **retire** generalized reversal recovery (`.8`, `.12`) |

No read may implicitly rewrite any of these artifacts.

Conventional CLI and session reconciliation compose retained
`elements.v6.jsonl`, current `elements.observations.jsonl`, and immutable
`elements.changes.jsonl` in memory. The Rosetta adapter receives that same
composed v6 dataset from its transport. Missing observations are an explicit
indeterminate evidence state, and a projection whose snapshot differs from the
requested reconciliation snapshot is stale. Reads never run extractors;
`scaffold` is the only refresh operation and requires initialized project
metadata so observed applicability never derives logical project identity from
a checkout path.

## Measured baseline

Measurements below are from the baseline commit and the committed `.elements`
dataset. They are not target budgets.

| Measure | Baseline |
| --- | ---: |
| top-level command families shown by primary help | 8 |
| non-robot callable CLI leaves | 34 |
| robot modes in the clap command group | 20 |
| all callable CLI leaves before help/version | 54 |
| robot modes advertised in the manifest | 19 |
| session request methods / client notifications / server events | 30 / 2 / 8 |
| provider capabilities, retained v1 / native v6 | 2 / 19 |
| generalized automation operations | 14 |
| tracked Rust lines, all crates | 99,349 |
| tracked Rust lines under crate `src/` | 93,040 |
| `elements-app` / CLI / core / schema source lines | 54,067 / 5,482 / 15,449 / 12,198 |
| session protocol / server source lines | 1,855 / 3,989 |
| committed registry / scaffold bytes | 5,036,548 / 8,570,048 |

Representative pretty-JSON default response sizes were:

| Query | Bytes | Answer-density observation |
| --- | ---: | --- |
| `--robot-summary --format json` | 14,691 | summary answer is mixed with repeated diagnostic/detail fields |
| `--robot-node el:file-change-ledger-rs-sg1vfe7zttjt --format json` | 12,868 | one requested identity requires over 12 KiB |
| `--robot-search change_ledger --format json --limit 10` | 3,501 | candidate rows include more detail than selection needs |
| `--robot-context "complete all open beads except destructive retirement" --format json --limit 80` | 5,048 | most bytes explain ranking rather than repository structure |
| `--robot-help --format json` | 35,624 | parallel hand-maintained surface is expensive to discover |

This is the output-density baseline: an exact one-node answer occupies 12,868
bytes, while natural-language context spends output on normalization, term
rarity, score thresholds, and tie-break traces. The target measures higher
answer content per fixed byte budget by keeping those diagnostics behind
`--evidence`/`explain`, not by pinning incidental serialized byte counts.

The sizes are `wc -c` counts including the trailing newline, using
`target/debug/elements-rust .elements/elements.scaffold.jsonl <QUERY>` except
for `--robot-help`, which needs no dataset. The historical 34 non-robot leaves
were `scaffold` + `capabilities` + six `change` + thirteen `intent` + two
`automation` + nine historical `enrich` leaves + `merge` + `session`. The
current Rust first-class `enrich` family advertises the eight callable commands
listed above and excludes the retired `policy` leaf. The robot clap group adds
20 callable modes; its baseline manifest accidentally omits callable
`--robot-diff`, hence the advertised count of 19.

No Rosetta client exists inside this repository. At retirement time, the sibling
`rosetta-rust` consumer still invoked `--robot-context` and `--robot-rollup` and
pinned `elements-rust/0.1.4`. The owner explicitly waived compatibility with
that current consumer and chose to migrate Rosetta after the simplified
Elements surface lands. The retirement therefore records, but does not conceal,
that coordinated follow-up.

## Completed retirement and retained recovery inventory

After replacement and conformance verification, the owner explicitly
authorized deletion of exactly these 21 tracked files:

- natural-language context:
  `crates/elements-app/src/robot_context.rs`,
  `testdata/context/natural-task-corpus.json`, and
  `testdata/context/resolver-evaluation.json`;
- generalized automation and organizational governance:
  `crates/elements-schema/src/automation_governance.rs`,
  `crates/elements-schema/tests/automation_governance_negative.rs`,
  `crates/elements-app/src/automation_executor.rs`,
  `crates/elements-app/src/automation_machine.rs`,
  `crates/elements-app/src/decision_ledger.rs`,
  `crates/elements-app/src/decision_reversal.rs`,
  `crates/elements-app/src/delegation_validation.rs`,
  `crates/elements-app/src/governance_contracts.rs`,
  `crates/elements-app/src/policy_catalog.rs`,
  `crates/elements-app/src/policy_catalog_store.rs`,
  `crates/elements-app/src/profile_selection.rs`,
  `crates/elements-app/src/risk_classification.rs`,
  `crates/elements-app/tests/automation_dogfood_conformance.rs`,
  `crates/elements-app/tests/governance_contract_conformance.rs`,
  `crates/elements-cli/tests/automation_commands.rs`,
  `testdata/automation-governance/invalid-contracts.json`, and
  `testdata/automation-governance/wire-contracts.jsonl`;
- parallel v5 conformance:
  `crates/elements-app/tests/v5_system_conformance.rs`.

No whole-file deletion was authorized for the multi-purpose CLI, library entry
points, session protocol/server, v6 workflow, or planned-intent modules.
Superseded flags, declarations, and dispatch arms there are retired with
in-place edits.

The following tracked legacy artifacts were deliberately retained because the
live migration check did not establish safe retirement:

- `.elements/elements.intent.migration.json`;
- `.elements/elements.intent.v1.jsonl`; and
- `.elements/elements.intent.v4-v5-source.jsonl`.

The six inventoried generalized-automation runtime artifacts were absent from
the worktree and therefore were not deletion targets:

- `.elements/elements.automation-policies.jsonl`;
- `.elements/elements.automation-profile-selection.jsonl`;
- `.elements/elements.automation-decisions.jsonl`;
- `.elements/elements.automation-executor.jsonl`;
- `.elements/elements.automation-reversals.jsonl`; and
- `.elements/elements.automation-reversal-executor.jsonl`.

Compatibility-only storage discovery remains readable for installations that
still possess those artifacts. Removing such discovery requires separate
consumer-migration, exact-byte recovery, and Git recovery evidence.

No documentation file deletion or move is anticipated. `README.md`, `AGENTS.md`,
`templates/elr_drop_in.md`, `templates/agents_info.md`, and
`docs/architecture/policy-governed-automation.md` receive only in-place edits or
compatibility labeling. Historical decisions remain reachable.

The completed authorization did not permit any additional deletion, move,
overwrite, or lineage compaction.
