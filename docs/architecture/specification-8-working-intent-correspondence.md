# Specification 8.0: Working Intent and Live Correspondence

Status: proposed normative specification for implementation and application migration.

Specification 8.0 supersedes the Specification 7.2 requirements that make
accepted intent a prerequisite for useful correspondence, reconciliation,
visualization, or agent guidance. It deliberately breaks the pre-release
active-intent contract: native Version 8 working, imported, pinned, and
accepted views are the only supported active intent authority. Retained
Specification 6 and 7 artifacts MAY remain available to explicit legacy
operations for audit or recovery, but they MUST NOT be read, projected, or
combined by the Version 8 workflow. No data migration is required.

The key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** are
to be interpreted as normative requirements.

## 1. Purpose

The primary purpose of an Elements implementation is to help people and agents
compare a desired software structure with the current state of a codebase.
That comparison must be useful while the desired structure is still being
created and revised.

An implementation conforming to this specification MUST therefore support
correspondence, reconciliation, visualization, and agent guidance when no
intent element has ever been accepted.

Acceptance is an optional facility for pinning, governance, audit, and
reproducibility. Acceptance MUST NOT be required for ordinary planning,
implementation, or comparison workflows.

This specification is intended to support, through the same operational model:

- a brownfield repository whose source already exists;
- a greenfield repository whose source is empty or only partly implemented;
- intent generated mechanically from source observations;
- intent generated in preparation for creating source;
- manually authored intent;
- imported intent;
- working changes based on a previously accepted intent version; and
- repositories that never use acceptance.

Existing Version 6 and Version 7 stores do not participate in this workflow.
Applications MAY expose separate, explicitly named legacy inspection or
recovery operations, but a legacy artifact MUST NOT silently change a Version
8 view, correspondence result, reconciliation report, pin, or acceptance.

## 2. Governing principles

### 2.1 Working intent is first-class

Current working or proposed intent is a complete and legitimate input to every
read-only comparison operation. An implementation MUST NOT treat an intent
element as ineligible merely because it is unaccepted.

### 2.2 Lifecycle does not determine comparability

Intent lifecycle, intent content version, observation coverage, and result
quality are independent dimensions. Implementations MUST represent them
separately and MUST NOT infer one from another.

In particular:

- `working` or `proposed` does not mean unreliable or unevaluable;
- `accepted` does not mean realized in source;
- `retired` or `superseded` does not make historical comparison impossible;
- a pinned version does not imply complete scaffold coverage; and
- incomplete evidence does not erase findings that can still be reported
  honestly.

### 2.3 Strictness is added at durable boundaries

Live work SHOULD be inexpensive to create, edit, replace, and discard.
Immutability, exact predecessor checks, attributable review, and append-only
history apply only when an operation explicitly requests the corresponding
durability or governance guarantee.

### 2.4 Reads do not silently create authority

Scaffold refresh, resolution, reconciliation, visualization, and other
ordinary reads MUST NOT silently accept intent or mutate accepted history.
They MAY create or refresh explicitly identified caches and disposable derived
data, provided those artifacts are not represented as intent authority.

### 2.5 Useful findings and proof strength are separate

A resolver SHOULD return the most useful supported finding and separately
describe the strength and completeness of the evidence. It MUST NOT collapse a
known match, absence, or ambiguity into a single undifferentiated
`indeterminate` state solely because the intent is working, the view is
unpinned, or unrelated observation coverage is incomplete.

## 3. Concepts

### 3.1 Intent element

An **intent element** describes a desired or contemplated software element.
It has a stable identity and current content. Its content can include kind,
placement, containment, relationships, constraints, correspondence selectors,
and advisory guidance.

An intent element MAY exist without an accepted revision, an observed source
counterpart, or a persisted authority record.

The native `kind` field describes the architectural classification. An author
MAY set the optional `observed_kind` identity to constrain the kind of its
direct observed counterpart independently. For example:

```json
{"kind":"semantic/package","observed_kind":"package","repo_relative_path":"internal/apply","language":"go"}
```

This is a fragment of an intent element, not a complete import record. Native
correspondence generation MUST use `observed_kind` when supplied and otherwise
use `kind` unchanged. Neither kind is a namespace alias: implementations MUST
NOT infer an observed kind by removing `semantic/` or by interpreting prose.
Path, language, and selector constraints remain conjunctive with the selected
observed kind; an exact observed ID does not override these constraints.

An architectural subsystem MAY explicitly target a `directory` or a `package`,
and an application MAY explicitly target a `codebase`, when the author intends
that counterpart. These are authoring decisions, not universal mappings.
Generated node correspondences use cardinality `one`; an abstract grouping is
not automatically a match to all its descendants or evidence of aggregate
fulfillment. Working intent with no direct source counterpart remains valid.

The observed-kind constraint is part of intent content. Editing it MUST affect
the working view witness and MUST NOT alter an earlier pin or accepted version.
The native schema manifest advertises `observed_kind` as an optional intent
field so consumers can discover support before authoring it.

### 3.2 Working intent

**Working intent** is the currently selected editable intent content. It MAY be
partial, internally unfinished, unpinned, or based on an accepted or imported
version. Working intent is operational data, not merely an authoring template.

Working intent MUST be usable by the same correspondence engine used for
accepted intent.

### 3.3 Intent view

An **intent view** is the exact set of intent elements selected for one
operation. It can be assembled from:

- working elements alone;
- a pinned or accepted base plus working changes;
- an imported set plus local changes;
- a historical pinned version; or
- an explicitly selected combination of scopes.

When a working element has the same stable identity as an element in the base,
the working element replaces that element in the effective view. A working
tombstone removes the element from the effective view without deleting the
base history.

The resolver MUST identify how the effective view was assembled. Duplicate
active identities that cannot be resolved by the declared overlay order are a
typed view conflict; they MUST NOT be resolved silently.

### 3.4 Pinned intent version

A **pinned intent version** identifies exact intent content by a revision,
content witness, immutable object identity, or equivalent reproducible
mechanism. Pinning does not require acceptance.

### 3.5 Accepted intent

**Accepted intent** is a pinned intent version to which an implementation or
organization has attached an acceptance decision. Acceptance records a
governance fact. It does not make the content newly eligible for
correspondence.

### 3.6 Observed codebase state

The **observed codebase state** is source-plane evidence derived from an
existing, empty, generated, or partially implemented codebase. It MUST remain
separate from intent even when intent was mechanically generated from that
state.

### 3.7 Correspondence

A **correspondence** relates one intent element to zero or more candidate
observed elements. A correspondence may use an exact match, a selector, or a
structured transition.

Correspondence evaluation is read-only. It describes the current relationship
between the selected intent view and selected observed state; it does not
accept intent or authorize source mutation.

## 4. Lifecycle and version model

### 4.1 Recommended lifecycle vocabulary

Implementations SHOULD support the following lifecycle values:

- `working`: current editable intent;
- `proposed`: intent deliberately presented as a proposal;
- `accepted`: a pinned version with an acceptance decision;
- `superseded`: a retained version replaced by a later selected version; and
- `retired`: a retained version no longer selected for ordinary current use.

An implementation MAY support additional lifecycle values. Unknown lifecycle
values MUST NOT by themselves make the intent content unreadable or
unevaluable.

### 4.2 Lifecycle selection

By default, a current intent view SHOULD include current working changes and
the selected current base. Historical `superseded` and `retired` versions
SHOULD be excluded from that default view, but MUST remain explicitly
selectable when retained.

Lifecycle state is a selection default and presentation property. It MUST NOT
be a resolver eligibility rule.

### 4.3 Editing accepted content

Accepted content MUST remain immutable when retained. An implementation MUST
nevertheless allow a user or agent to create an ordinary working change based
on it without first withdrawing, superseding, or re-approving the accepted
version.

The accepted version remains in history. The working version becomes the
effective version in a view that selects the working overlay. Correspondence
against that view MUST use the working content immediately.

### 4.4 Disposable and durable revisions

Working state MAY be mutable and replaceable. Implementations MAY provide
autosave or local history, but this specification does not require append-only
retention of every edit.

Pinned and accepted versions MUST be immutable. A later pinned or accepted
version MUST have a new revision or object identity. Accepted-history stores
MUST remain append-only unless an explicitly advertised archival policy states
otherwise.

## 5. Roots, containment, and incomplete intent

### 5.1 Explicit roots remain useful but are not an entry requirement

An explicit codebase root provides a stable anchor for containment comparison
and SHOULD be used when available. Working and proposed views MUST NOT be
rejected merely because they lack an explicit or accepted root.

### 5.2 Virtual roots

When a selected intent view has no explicit root, an implementation MUST be
able to construct a read-only virtual root for the applicable project and
repository scope. The virtual root:

- is derived data, not accepted intent;
- MUST NOT be silently persisted as user-authored authority;
- MAY anchor visualization and root-relative comparison;
- MUST be reported with `root_origin: virtual`; and
- MUST have a deterministic identity within the operation or workspace.

Top-level intent elements without an explicit parent are attached to the
virtual root for evaluation. Their parentage remains inferred rather than
authored.

### 5.3 Multiple roots and fragments

A working view MAY contain multiple explicit roots, disconnected fragments, or
elements whose parent is not yet known. The implementation SHOULD evaluate the
parts it can evaluate and return typed structural findings for the remainder.

It MUST NOT report ambiguous or multi-root containment as an authoritative
containment match. It MUST NOT prevent independent element correspondence from
being evaluated when that evaluation does not depend on the ambiguous
containment.

### 5.4 Root binding

An explicit, exact binding between an intent root and an observed codebase root
provides the strongest containment evidence. When such a binding is absent,
the implementation MAY infer a unique repository-scoped binding for live use.
During reconciliation, a single exact, non-truncated correspondence between
the one explicit intent root and one observed codebase root is itself exact
binding evidence; callers do not need to repeat that proven pair as a separate
binding input. The result identifies this evidence source as
`correspondence`.

An inferred binding MUST be identified as inferred. Ambiguous binding MUST be
reported as ambiguous, but it SHOULD invalidate only results that depend on
that binding. An indeterminate binding MUST include a typed structural finding
when no exact correspondence, explicit binding, or unique inference explains
the root; `indeterminate` with empty bindings and no finding is not a valid
reconciliation result.

## 6. Unified greenfield and brownfield operation

Implementations MUST use the same intent-view and correspondence model for
greenfield and brownfield repositories.

The operational pipeline is:

```text
selected intent view + selected observed codebase state
    -> candidate selection
    -> correspondence findings
    -> evidence description
    -> optional guardrail decisions
```

The origin of either side does not change the correspondence algorithm.

### 6.1 Brownfield derivation

A derivation operation MAY generate working intent from an observed scaffold.
The generated intent MUST be usable immediately. It MUST NOT require bootstrap
acceptance before editing, correspondence, reconciliation, or visualization.

A derivation SHOULD record its source snapshot, scope, policy, and observed
identities when available. Missing provenance reduces reproducibility but does
not make the generated working intent unusable.

Derivation MUST NOT imply that every observed structure is desired. Generated
intent SHOULD be labeled with `origin: as_built` or an equivalent basis.

### 6.2 Greenfield operation

Intent authored before source exists MUST be fully eligible for
correspondence. When complete observation establishes that the applicable
source scope is empty, an absent target is a known `not_yet_realized` finding,
not an invalid intent record.

As source is added, the same correspondence may progress through absent,
partial, ambiguous, conflicting, and matched findings without changing the
intent lifecycle.

### 6.3 Scoped views

An intent view and an observed state MAY each declare a scope. Evaluation MUST
distinguish:

- content known to be absent inside a completely observed scope;
- content outside the selected scope; and
- content whose observation coverage is unknown or incomplete.

A scoped view need only be closed enough to evaluate the claims it contains.
It need not enumerate every repository element or every omitted observation.

## 7. Planned correspondence record

### 7.1 Eligibility

A planned correspondence MAY reference any readable intent element regardless
of lifecycle. It MUST identify a stable intent element identity. It MAY pin an
exact intent version, but pinning is optional for live operation.

Implementations MUST support the logical equivalent of the following Version 8
record:

```json
{
  "schema_version": "elements.planned-correspondence/2.0",
  "record_type": "planned_correspondence",
  "planned_correspondence_id": "planned-correspondence:account-service",
  "intent_element_id": "intent:account-service",
  "intent_version": {"mode": "current"},
  "applicability": {"project_id": "project:service"},
  "match": {
    "element_kind": "file",
    "repo_relative_path": "src/domain/accounts/service.py",
    "language": "python"
  },
  "advisory": "Create or move the account service to the domain package."
}
```

For a pinned comparison, `intent_version` may instead contain exact revision
and witness fields:

```json
{
  "mode": "pinned",
  "revision_id": "intent-revision:account-service:7",
  "witness": "sha256:<exact-intent-content-witness>"
}
```

### 7.2 Current-version resolution

`{"mode":"current"}` resolves through the selected intent view. The result
MUST report the exact content actually used. If that content has a witness, the
result SHOULD include it. Otherwise the result MUST identify it as unpinned.

Changing the working content changes later live results. This is expected and
does not require a lifecycle transaction.

### 7.3 Pinned-version resolution

A pinned version requires the exact selected content. If it is unavailable or
has a different witness, the implementation MUST report a typed intent-version
error. It MAY still offer a separately labeled comparison against current
content, but it MUST NOT substitute current content for the requested pinned
content silently.

### 7.4 Selectors and cardinality

Correspondence MAY select candidates by exact path, element kind, language,
semantic locator, supported path patterns, tags when supported by the observed
schema, or another advertised selector dimension.

Cardinality SHOULD support:

- `one`: exactly one candidate is intended;
- `one_or_more`: at least one candidate is intended;
- `zero_or_one`: zero or one candidate is intended; and
- `any`: any candidate population is permitted, including zero unless a
  profile explicitly uses the legacy non-empty meaning.

Implementations reading the Specification 7 meaning of `any` MUST preserve its
legacy non-empty interpretation for those records and report the interpretation
used.

Candidate truncation MUST be reported. It MUST weaken only conclusions that
depend on unseen candidates; it MUST NOT erase an already proven existential
match.

### 7.5 Advisory content

Advisory text MAY guide people and agents but MUST NOT silently create a
machine-enforced conformance rule. Required guardrails must be structured or
explicitly selected by a policy that interprets a declared advisory field.

## 8. Correspondence result model

### 8.1 Independent result dimensions

A Version 8 result MUST report, separately:

1. the finding;
2. intent-version status;
3. observation evidence status;
4. binding or selection confidence;
5. lifecycle metadata; and
6. any guardrail decision.

Implementations MUST NOT encode all of these dimensions into one state whose
meaning cannot be separated by consumers.

### 8.2 Finding vocabulary

The recommended finding values are:

- `matched`: the required candidate relationship is present;
- `absent`: no candidate is observed in a scope where absence can be
  established;
- `not_yet_realized`: a planned target is absent and no policy treats that
  absence as a violation;
- `ambiguous`: too many or indistinguishable candidates prevent unique
  selection;
- `partially_realized`: only part of a structured or multi-element expectation
  is present;
- `conflicting`: observed content contradicts a structured intent constraint;
- `outside_scope`: the candidate question falls outside selected observation
  scope;
- `unknown`: available evidence cannot establish presence or absence; and
- `unsupported`: the implementation cannot evaluate the requested selector or
  relationship.

Profiles MAY add typed findings. Consumers MUST branch on structured identities
rather than explanatory prose.

### 8.3 Intent-version status

The result MUST identify whether the evaluated intent content was:

- `working_unpinned`;
- `working_pinned`;
- `proposed_pinned`;
- `accepted_pinned`;
- `historical_pinned`; or
- another explicitly described status.

These values describe reproducibility and lifecycle; they do not change the
finding.

### 8.4 Observation evidence status

The result SHOULD describe observation evidence using structured properties
such as:

- snapshot identity and witness, when available;
- coverage `complete`, `partial`, `stale`, `missing`, or `conflicting`;
- applicable project and source scope; and
- candidate identities and witnesses.

Coverage is evaluated for the scope needed by the individual claim. Partial
coverage elsewhere in the repository MUST NOT make an independent exact match
indeterminate.

### 8.5 Confidence

The result SHOULD identify selection or binding confidence as:

- `exact`: established directly by the declared structured rule;
- `inferred`: selected by a deterministic advertised inference policy;
- `ambiguous`: multiple candidates or bindings remain; or
- `indeterminate`: evidence needed for the particular conclusion is missing.

An inferred result remains useful but MUST be distinguishable from an exact
result.

### 8.6 Example result

```json
{
  "schema_version": "elements.correspondence-result/8.0",
  "intent_element_id": "intent:account-service",
  "intent_revision_id": "intent-revision:account-service:working-42",
  "intent_version_status": "working_unpinned",
  "intent_lifecycle": "working",
  "finding": "matched",
  "confidence": "exact",
  "observation": {
    "coverage": "complete",
    "snapshot_id": "snapshot:42"
  },
  "candidates": [
    {
      "element_id": "source:file:src/domain/accounts/service.py",
      "repo_relative_path": "src/domain/accounts/service.py"
    }
  ],
  "guardrail": {
    "decision": "allow",
    "severity": "info"
  }
}
```

### 8.7 Legacy state projection

An implementation MAY include a derived Specification 7-compatible state such
as `satisfied`, `missing`, or `indeterminate`. If provided, it MUST be labeled
as a legacy projection and MUST NOT replace the Version 8 dimensions.

### 8.8 Unmapped-kind diagnostic

The native result MAY include a `diagnostics` array, bounded to one entry.
When a generated correspondence uses an implicit `semantic/*` kind and no
eligible observation has that exact kind, the resolver reports
`correspondence.unmapped_semantic_kind` with the semantic kind and an authoring
hint. This does not establish that the intended implementation is absent and
MUST NOT change the finding, coverage, confidence, or lifecycle dimensions.

Custom observed kinds that exactly equal the semantic kind remain supported.
A path or language mismatch when the requested kind is present MUST NOT be
reported as an unmapped-kind problem. Consumers can inspect the optional
diagnostic while preserving `unknown` under incomplete observation and the
normal absence finding under complete observation.

## 9. Structured transitions

Moves, splits, merges, recreations, and identity-preserving changes MAY be
described with structured transitions. A working transition MAY be incomplete.

Omitted optional transition fields mean that the author has not constrained
that dimension. They MUST NOT make the entire correspondence invalid.

For example, a move may identify a source and target without deciding whether
the legacy source must disappear. The result can report both source and target
presence while leaving cleanup unconstrained.

An implementation MUST validate any constraints that are declared. It MUST NOT
invent identity continuity, deletion requirements, or merge completeness from
advisory prose.

A transition MAY use selectors when its cardinality and candidate population
can be reported safely. If exact identity is necessary for a destructive
operation, the guardrail layer must require exact resolution before that
operation; the correspondence record itself need not be rejected merely for
being broad.

## 10. Agent guardrails

### 10.1 Purpose

Correspondence results exist primarily to help an agent understand what is
present, what is intended, and what actions are safe. Guardrails SHOULD guide
ordinary work without imposing approval ceremony on every change.

### 10.2 Policy levels

Implementations SHOULD distinguish at least:

- `informational`: reported for orientation;
- `advisory`: the agent should account for the finding but may proceed;
- `required`: an explicit policy requirement that must be satisfied; and
- `blocking`: the requested operation is unsafe without disambiguation or
  additional authority.

The default policy for unaccepted intent SHOULD be informational or advisory,
not blocking.

### 10.3 Appropriate blocking conditions

An implementation SHOULD reserve blocking decisions for conditions such as:

- a destructive action has multiple plausible targets;
- an identity collision would overwrite unrelated content;
- the requested mutation would alter protected accepted history;
- a declared required boundary would be crossed;
- a structurally impossible change cannot be represented safely; or
- an explicitly configured project policy requires review.

The following conditions MUST NOT be blocking by themselves:

- no intent has been accepted;
- an intent element is working or proposed;
- a virtual root is used for a comparison that does not require exact root
  authority;
- a greenfield target is not yet realized; or
- unrelated repository coverage is incomplete.

### 10.4 Correspondence does not itself authorize mutation

A `matched` finding means that the correspondence rule found a candidate. It
does not by itself authorize modification or deletion. Agents MUST still honor
applicable mutation policy and SHOULD require exact target identity before a
destructive change.

## 11. Pinning, acceptance, and review

### 11.1 Pinning

Users and agents MAY pin any current intent view without accepting it. Pinning
MUST capture exact content or an exact content witness sufficient for later
reproduction.

### 11.2 Acceptance

Acceptance MAY attach an attributable decision to a pinned version. Acceptance
MUST NOT modify the pinned content. It MUST NOT be necessary to continue
editing a descendant working version.

### 11.3 Review profiles

An implementation MAY advertise review profiles. A lightweight profile MAY
pin and accept atomically. A protected profile MAY require separate planning,
approval, and application steps with compare-and-set validation.

The presence of a protected profile MUST NOT force unrelated workspaces or
repositories to use it. Applications MUST make the selected policy visible and
SHOULD default to the least burdensome profile consistent with explicit project
configuration.

### 11.4 Accepted history

Accepted revisions and their decisions MUST remain immutable and attributable.
Later working edits do not rewrite that history. A later accepted version MAY
name its predecessor, but working correspondence does not require such a
transaction.

## 12. Operations

Conforming applications SHOULD expose the following logical operations. Names
may vary, but behavior must be available.

### 12.1 `intent view`

Constructs and reports the effective intent view, including base, overlays,
tombstones, scopes, lifecycle metadata, roots, and conflicts. This operation is
read-only.

### 12.2 `intent derive`

Creates or previews working intent from an observed state under a declared
policy. Its output is immediately eligible for correspondence. Acceptance is
not part of this operation.

Production selection uses the same effective source-population rules as the
structural production view. Explicit observation facts classify test,
generated, third-party, and unsupported-language sources. A `testdata` path
segment is test scope even when an older observation omitted an explicit test
flag. A package whose complete descendant-file population is nonproduction
inherits those classifications; other non-file containers inherit a direct
canonical parent's classification only when they have no direct
classification. The codebase remains as the required explicit root. These
rules make the production derivation set equal to the structural production
set plus that codebase root, subject only to explicitly requested kind and path
filters.

Every derived record reports a non-empty `source_scope_classification` with
effective populations and a stable reason. The classification also retains
the raw observed facts so inferred fixture-path and containment classifications
remain distinguishable from provider-recorded facts.

### 12.3 `correspondence resolve`

Resolves one current or pinned planned correspondence against a selected
observed state. It accepts intent of any lifecycle.

### 12.4 `correspondence resolve-batch`

Resolves the selected current intent view in a bounded batch. Aggregate counts
must describe the complete selected population even when detail rows are
paged. Truncation must be explicit.

### 12.5 `reconcile`

Produces correspondence, containment, transition, and guardrail results for a
selected intent view and observed state. Bare reconciliation is read-only and
requires no approval.

### 12.6 `intent pin`

Creates an immutable reproducible version of a selected intent view. It does
not imply acceptance.

### 12.7 `intent accept`

Attaches an acceptance decision to an exact pinned version under the selected
review profile. This operation is optional for ordinary use.

## 13. Compatibility and migration

### 13.1 Legacy artifacts are outside the active Version 8 authority

Version 8 operations MUST NOT read Specification 6 planned assertions,
Specification 7 planned-correspondence revisions, assertion-basis records, or
legacy acceptance records when selecting an active view or producing
correspondence and reconciliation results. A repository MAY retain those
bytes, but their presence, absence, validity, or lifecycle MUST be irrelevant
to the active Version 8 result.

Explicit legacy operations MAY decode and report those artifacts for audit or
recovery. Such operations are not Version 8 views and MUST be named and
advertised as legacy; they MUST NOT be used as implicit inputs to native
Version 8 operations.

### 13.2 Native derivation replaces as-built bootstrap

As-built derivation MUST read the current native observation contract and
produce native Version 8 working elements directly. It MUST preserve source
snapshot, applicability, policy, and exact observed identities without
requiring an accepted assertion base, assertion-basis append, or bootstrap
review transaction.

### 13.3 Native pins and acceptance are the only durability boundary

Existing accepted Version 8 pins remain immutable and may be selected
explicitly. A working overlay MAY replace their content in a new effective
view without altering the retained pin. `intent pin` and `intent accept` are
the only Version 8 durability and governance operations; no Version 6 or 7
record is upgraded implicitly.

### 13.4 Result migration

Applications SHOULD migrate consumers away from branching solely on the
Specification 7 states `satisfied`, `missing`, `ambiguous`, and
`indeterminate`. Consumers should instead use the separate Version 8 finding,
evidence, confidence, lifecycle, and guardrail fields.

## 14. Conformance requirements

An application conforms to Specification 8.0 only if all of the following are
true:

1. It can create or load working intent when no accepted authority exists.
2. It can resolve exact correspondence for that working intent.
3. It can resolve selector correspondence for that working intent.
4. It can reconcile an entirely unaccepted intent view against a brownfield
   scaffold.
5. It can reconcile an entirely unaccepted intent view against an empty or
   partial greenfield scaffold.
6. It reports intent lifecycle separately from correspondence findings.
7. It reports observation coverage separately from correspondence findings.
8. It does not require approval for live read-only resolution or
   reconciliation.
9. It allows a working edit based on accepted content without modifying the
   accepted record.
10. It evaluates the working edit immediately.
11. It supports a virtual root when no explicit root exists.
12. It localizes ambiguous or incomplete evidence to dependent results when
    possible.
13. It does not silently accept intent during reads, derivation, or scaffold
    refresh.
14. It retains immutable accepted history when acceptance is used.
15. It makes policy-based blocking decisions explicit and structured.

## 15. Required implementation scenarios

Applications migrating from Specification 7 SHOULD add automated coverage for
at least the following scenarios.

### 15.1 Unaccepted brownfield work

1. Extract a scaffold from an existing repository.
2. Generate working intent from part of that scaffold.
3. Edit one generated intent element.
4. Resolve and reconcile without accepting anything.
5. Verify that matched, absent, ambiguous, and containment findings are useful
   and that no accepted authority bytes are written.

### 15.2 Unaccepted greenfield work

1. Create working intent in an empty repository.
2. Reconcile and receive `not_yet_realized` findings under complete empty
   coverage.
3. Add only part of the planned source.
4. Reconcile and receive matched and partially realized findings.
5. Complete the source and receive matched findings without changing intent
   lifecycle.

### 15.3 Editing accepted intent

1. Select an accepted pinned version as a base.
2. Modify one element in the working overlay.
3. Confirm that the accepted bytes and witness remain unchanged.
4. Confirm that live correspondence uses the working version.
5. Confirm that a historical comparison can still select the accepted version.

### 15.4 Missing root

1. Create several working intent elements with no explicit root.
2. Construct a deterministic virtual root.
3. Render the hierarchy and evaluate independent correspondences.
4. Report inferred root evidence without writing an accepted root.

### 15.5 Localized incomplete coverage

1. Provide complete coverage for one source scope and incomplete coverage for
   another.
2. Confirm that exact findings in the complete scope remain exact.
3. Confirm that only dependent findings in the incomplete scope become unknown
   or weakened.

### 15.6 Optional acceptance

1. Complete all preceding workflows without acceptance.
2. Pin the current view and reproduce its results.
3. Optionally accept the pinned view.
4. Confirm that acceptance adds governance metadata but does not change the
   correspondence findings solely because lifecycle changed.

## 16. Non-goals

Specification 8.0 does not require:

- acceptance of any intent element;
- a review ledger for repositories that do not use acceptance;
- retention of every working edit;
- complete modeling of an entire repository;
- exact root authority before all useful comparison;
- treating planned absence as failure;
- automatic permission for an agent to modify a matched element; or
- reinterpretation or rewriting of historical Specification 6 or 7 bytes;
- implicit migration of a Version 6 or 7 artifact into Version 8 authority; or
- compatibility behavior that allows a retained legacy artifact to affect a
  native Version 8 result.

## 17. Summary of normative change from Specification 7.2

Specification 7.2 made accepted, rooted intent the center of durable planned
correspondence. Specification 8.0 makes the current selected intent view the
center of all operational correspondence.

The resulting rules are:

> Implementations MUST support correspondence, reconciliation, visualization,
> and agent guidance over current native Version 8 working intent without
> requiring any intent element to be accepted. Acceptance MAY pin an exact
> intent version and add governance or audit guarantees, but MUST NOT be
> required for ordinary planning or implementation workflows.

> Implementations MUST keep retained Version 6 and Version 7 artifacts out of
> active Version 8 composition. Any legacy inspection or recovery path MUST be
> explicit and MUST NOT be advertised as a Version 8 authority.

Acceptance remains useful. It is no longer the price of admission.
