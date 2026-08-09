# Specification 6 Elements wire contracts

## Status and scope

This document fixes the public Elements-owned wire decisions required to
implement Multi-Application System Specification 6.0. It is normative for new
v6 records. Specification 5.0 records remain compatibility inputs and are not
reinterpreted in place.

The contract has four design rules:

1. planned architecture is an open-world set of retained assertions;
2. every persisted conclusion identifies the exact revisions, definitions,
   applicability, coverage, and snapshot witnesses on which it depends;
3. provider authority is represented in the record shape rather than inferred
   from a path, name, or execution order; and
4. strict core records and extensible relationship vocabularies are separate
   concerns.

## Independent versions

System-specification, native-record, provider-capability, session-protocol, and
external-reference versions advance independently. No client may infer support
for one from another.

| Contract | v6 choice | Compatibility rule |
| --- | --- | --- |
| Multi-Application System Specification | `6.0` | Describes semantics; it is not a record decoder version. |
| Planned architecture assertions | `elements.intent/4.0` | New writes only. `elements.intent/3.0` bytes remain readable and immutable. |
| Observed semantic graph | `elements.graph/2.0` | Does not change the existing scaffold format by implication. |
| Relationship-type registry | `elements.relationship_registry/1.0` | Independently revisioned registry records. |
| Observation coverage | `elements.observation_coverage/1.0` | Coverage is versioned independently from observed graph records. |
| Planned-to-observed correspondence | `elements.correspondence/2.0` | v5 binding records remain readable as v5 records. |
| Reconciliation findings | `elements.reconciliation/2.0` | A derived, witnessed record; not planned intent. |
| Native v6 capability document (`--contract-version 6.0`) | `elements.capabilities/2.0` | Advertises each supported native record/provider schema explicitly. |
| Primary registry discovery (`capabilities`) | `elements.capabilities/4.0` | Recipe-first concise operation summaries by default; exact operation/recipe selectors and explicit expert detail expose deeper contracts and plumbing. |
| Viewer session protocol | `1.1` | Remains `1.1` until that protocol's fields or behavior change. |
| External-reference envelope | `4.0` | Remains `4.0`; v6 uses its existing fields without reinterpretation. |

The capability document lists `system_spec_versions`,
`record_schema_versions`, `reference_versions`, and operation-specific
contract versions separately. Advertising `elements.intent/4.0` does not
advertise v6 reconciliation, observation coverage, or a viewer capability.
Likewise, a `1.1` session handshake does not establish that the provider can
decode any v6 native record.

All new records use a namespaced schema value. A decoder rejects an unsupported
major version. A newer minor version may be accepted only when the capability
document explicitly advertises that exact minor version.

## Strict wire conventions

Core v6 structs reject unknown top-level fields, unknown enum values, blank
identities, duplicate set members, invalid timestamps, invalid intervals,
non-monotonic revisions, and witnesses that do not match canonical content.
Collections are serialized in their documented deterministic order.

SHA-256 witnesses use lowercase
`sha256:<64 lowercase hexadecimal digits>`. A record's `content_witness` is
computed over its canonical JSON form with `content_witness` omitted. Object
keys are lexicographically ordered. Fields documented as sets are sorted and
deduplicated before hashing. Array order is retained where order has semantic
meaning.

Extension data is allowed only in an explicit `extensions` object. Each key in
that object is a namespaced identity owned by the producing provider. Unknown
fields are never silently moved into `extensions`.

Stable structured error codes include:

- `unsupported_schema_version`;
- `malformed_core_record`;
- `unknown_core_relationship_type`;
- `unresolved_relationship_type`;
- `foreign_authority_field`;
- `content_witness_mismatch`;
- `revision_gap`;
- `identity_collision`; and
- `incompatible_applicability`.

Messages may become more descriptive without changing these codes.

## The common planned-assertion record

The deferred choice between one assertion record and several unrelated native
records is resolved in favor of one retained record with a tagged `target`
subtype:

```json
{
  "schema_version": "elements.intent/4.0",
  "record_type": "planned_architecture_assertion",
  "id": "assertion-revision:api-storage:2",
  "assertion_id": "assertion:api-storage",
  "revision": 2,
  "content_witness": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "recorded_at": "2026-07-27T12:00:00Z",
  "project_id": "project:widgets",
  "lifecycle": "accepted",
  "applicability": {
    "project_id": "project:widgets",
    "semantic_plane": "semantic"
  },
  "provenance": {
    "kind": "declared",
    "actor": "user:architecture-reviewer"
  },
  "rationale": "The API must not bypass the storage interface",
  "target": {
    "kind": "relationship",
    "source": {"planned_element_id": "plan:api"},
    "target": {"planned_element_id": "plan:storage"},
    "relationship_type_id": "elements.core/depends_on",
    "strength": "prohibited",
    "match": {"kind": "direct"}
  },
  "realization_work_refs": []
}
```

The common envelope supplies:

- `assertion_id`, the stable living identity;
- `id`, the immutable identity of exactly one revision;
- a positive, contiguous `revision`;
- deterministic `content_witness` and `recorded_at`;
- Elements project, lifecycle, applicability, provenance, and rationale; and
- zero or more typed `realization_work_refs`.

Lifecycle is one of `proposed`, `accepted`, `deferred`, `withdrawn`,
`not_applicable`, or `superseded`. Only `accepted` assertions may constrain
conformance. `withdrawn`, `not_applicable`, and `superseded` revisions carry an
explicit lifecycle decision with rationale, actor provenance, time, and, for
replacement or supersession, the replacement `assertion_id`.

`realization_work_refs` use a `reference_version:"4.0"` envelope whose provider
is `beads` and whose record kind is `issue`. Each entry also states one role
from `realize`, `revise`, `verify`, or `investigate`, plus rationale,
provenance, and recording time. Bead status, priority, dependencies, and
readiness are not copied into Elements records.

### Assertion variants

`target.kind` is exactly one of `node`, `relationship`, `placement`, or
`cardinality`.

A `node` target contains a name, description, planned Element kind, and
`direct_realization`, whose value is:

- `unasserted`: no local counterpart requirement;
- `permitted`: a reviewed correspondence may identify a counterpart, but
  absence is not a finding; or
- `required`: an applicable accepted assertion requires one unambiguous
  primary counterpart.

Composition is not a mutually exclusive node mode. Every node may have planned
constituents and observed-but-unplanned constituents. Composition is open
unless a cardinality assertion closes a specifically named membership scope.

A `relationship` target contains typed source and target endpoints, one
`relationship_type_id` or one constrained relationship family, strength
`required` or `prohibited`, and match semantics. Match semantics are either
`direct` or `path`; a path lists allowed relationship types and may list
allowed or prohibited intermediate Element kinds. `preferred` is not a valid
v6 strength.

An endpoint is either:

- `{"planned_element_id":"..."}`, pinning a stable node-assertion identity; or
- `{"selector":{...}}`, a typed selector contained in and witnessed by the
  assertion revision.

Selector fields are conjunctive. Values within a selector field are
alternatives. Names, descriptions, embeddings, and provider ranking are never
identity mechanisms.

A `placement` target names an ancestor endpoint, descendant endpoint, and
either `direct` or `descendant_path` semantics. `descendant_path` may constrain
the composition relationship types and intermediate Element kinds. It never
creates placeholder Elements. Direct containment is represented only by
`direct`.

A `cardinality` target names a subject endpoint, relationship type or family,
direction, integer `minimum`, and either an integer `maximum` or
`maximum:"unbounded"`. It also contains `membership:"open"` or
`membership:"exhaustive"`. Exhaustive membership is meaningful only for the
declared type or family, direction, scope, and applicability; it does not close
the rest of the graph.

### Node identity and v5

For a migrated v5 planned Element, the v6 node assertion's `assertion_id`
reuses the exact `planned_element_id` value. It is not derived from a revision,
path, name, or content hash. A new v6 node also uses that stable identity
scheme. Non-node assertions receive their own stable `assertion_id`.

The first v6 revision records its migration provenance and the exact source v5
revision identity and witness. It does not replace that v5 record:

- v5 `concrete` plus `realization:"expected"` becomes
  `direct_realization:"required"` with open composition;
- v5 `concrete` without an expectation becomes
  `direct_realization:"permitted"` with open composition;
- v5 `composed` becomes `direct_realization:"unasserted"` until reviewed
  correspondence or explicit migration evidence permits or requires it; and
- v5 `parent_id` becomes a placement assertion with
  `descendant_path` semantics unless direct containment was explicitly
  witnessed.

## Relationship-type registry

The Elements core registry reserves the namespace `elements.core/`. Version
1.0 contains these type identities:

| Type identity | Default family/lens | Edge semantics |
| --- | --- | --- |
| `elements.core/source_contains` | source | direct |
| `elements.core/lexically_declares` | lexical | direct |
| `elements.core/semantic_member_of` | semantic membership | direct |
| `elements.core/defines` | source-to-semantic | direct |
| `elements.core/included_in_build` | build | direct |
| `elements.core/depends_on` | dependency | direct |
| `elements.core/exports` | semantic/build | direct |
| `elements.core/generated_from` | generation | direct |
| `elements.core/compiled_into` | build | direct |
| `elements.core/instantiates` | runtime | direct |
| `elements.core/provisions` | deployment | direct |
| `elements.core/owned_by` | ownership | direct |

No core relationship is implicitly transitive. A planned path assertion
explicitly declares which relationship types may be traversed.

### Physical directory Elements and source containment

The CCSM scaffold's closed `ElementKind` and `StructuralLevel` sets include
`directory`. A directory semantic locator has exactly one identity-bearing
path: a non-empty, normalized, slash-separated, non-dot repository-relative
`repo_relative_path`. Canonical ordering places directory between codebase and
package. Retrying the exact locator reuses the persistent registry identity.
A changed locator mints a different identity; basename, descendant set or
content, fingerprints, and Git history never infer rename/move continuity.
Directory registry entries accept neither fingerprint evidence nor alias
locators. A future reviewed transfer contract may add an explicit continuity
mechanism, but generated registry state and hand-edited aliases may not do so.

The source lens revision 2 adds `directory` membership. The
`elements.core/source_contains` definition revision 2 permits source kinds
`codebase`, `directory`, and `package`, and target kinds `directory`, `package`,
and `file`. Both revision records have new revision identities and canonical
content witnesses; revision 1 bytes remain immutable historical definitions.
No new relationship type is introduced.

The primary direct source tree is singular:

- an ordinary directory contains its immediate included child directories and
  files;
- a package-root directory contains the distinct package Element declared by
  its manifest;
- that package contains its package-relative included directories and files;
- a root package attaches directly beneath the codebase; and
- no `.` or empty directory Element is minted.

Only a syntactically valid, included Cargo manifest containing `[package]`
declares a package. A `[workspace]`-only manifest supplies discovery context but
not a package Element. Malformed manifests, excluded workspace members,
out-of-scope manifests, and manifests reached only through ignored, generated,
or symlink-escaped inputs create no package. The source analyzer derives
directory facts only from its selected source/package inputs, so its
`source_contains` coverage stays `partial`: absence of a directory or child is
not proof of complete filesystem, build, artifact, runtime, deployment, or
ownership absence.

The scaffold performs this derivation once, after repository ignore,
requested-language, extractor, generated-source, and Cargo workspace
member/exclude selection. Per-language `FileFacts` never contain directory
facts. Every walked Cargo manifest is part of the Rust selection-control
witness, including malformed, workspace-only, and excluded manifests whose
future edits could change ownership. The nearest manifest is a hard ownership
boundary: only an included valid `[package]` owns the file, and other boundary
states do not fall through to an outer package. Directory ancestors are the
sorted unique ancestors of selected non-generated sources and included Cargo
packages; ignored-only, generated-only, excluded-only, and symlink-only paths
therefore mint no directory identity.

This is an additive producer capability but not a transparent change for
closed-enum consumers: older CCSM readers can reject the new `directory` kind,
and consumers pinned to source-lens or `source_contains` revision 1 must opt in
to revision 2. Existing package and file identities retain their exact-locator
rules; inserting directory nodes does not rewrite accepted architecture intent
or imply Goal or Bead state.

An `elements.relationship_registry/1.0` definition is an immutable retained
revision. It contains stable `relationship_type_id`, exact revision identity
and number, content witness, family and default lens, permitted source and
target kind sets, direction, optional inverse type, edge semantics,
cardinality semantics, applicability rules, observation authority and
provenance expectations, and `compatibility_version`.

Core definitions are published by Elements. Language, build, runtime, and
infrastructure providers federate definitions under namespaces they control.
A provider capability advertises registry snapshot identity and witness. Two
definitions with the same type identity and revision but different witnesses
are a registry conflict; both inputs remain visible and provider order does not
select one.

### Unknown relationship types

A syntactically valid `elements.graph/2.0` relationship whose
namespaced type is not in the active registry is retained with its identity,
endpoints, snapshot, applicability, provenance, witness, and namespaced
extension payload intact. It is reported deterministically as
`unresolved_relationship_type` and cannot satisfy or violate a normative
assertion until its exact definition is available.

An unrecognized type in the reserved `elements.core/` namespace is not treated
as a third-party extension. It fails with
`unknown_core_relationship_type`, because accepting it would allow a consumer
to invent core semantics.

A malformed common relationship record fails with
`malformed_core_record`; retaining unknown relationship vocabulary never
means retaining malformed core data. Consumers must not map an unknown type to
`depends_on`, containment, or any other familiar type.

## Snapshot and applicability witnesses

`ApplicabilityContext` is the shared envelope used by assertions,
observations, correspondence, coverage, and reconciliation. It contains:

- required `project_id`;
- optional repository identity, revision, and branch;
- required semantic observation plane when a correspondence is evaluated;
- an optional bounded scope made from root Element identities and path
  patterns;
- optional language and analyzer identity/version;
- optional build profile, features, target, and dependency-resolution witness;
- optional environment and configuration witness;
- optional deployment target;
- optional runtime interval; and
- namespaced relationship-specific `extensions`.

`SnapshotWitness` separately contains a stable snapshot identity, deterministic
content witness, observation time, and the ordered input witnesses used to
construct it. Every observation, coverage report, correspondence, and
reconciliation record pins a snapshot witness. A planned assertion may omit a
snapshot because it describes intent, but it still declares applicability.

Compatibility is field based. Values for every dimension declared by both
contexts must agree. A dimension required by one input but omitted by another
makes composition `indeterminate`, not compatible. A registry definition may
add stricter requirements for its relationship type. A composer may retain
incompatible observations only when it qualifies them as separate inputs; it
may not merge them into one unqualified graph.

## Observation and coverage records

An `elements.graph/2.0` observed Element and observed relationship have
separate stable identities. An observed relationship record identifies source
and target Element identities, exact relationship type definition revision and
witness when known, provenance, applicability, snapshot, source evidence, and
its own content witness.

An `elements.observation_coverage/1.0` coverage record contains:

- `coverage_id` and `content_witness`;
- exactly one relationship type or an explicitly enumerated family;
- one status from `complete`, `partial`, `indeterminate`, `not_observed`, or
  `not_applicable`;
- bounded scope and applicability;
- snapshot witness;
- provider and analyzer identity/version;
- relationship semantics or exact definition witnesses; and
- all witnessed analyzer inputs supporting the claim.

`complete` means complete only for this exact tuple. It does not imply complete
coverage of another scope, snapshot, analyzer version, type definition,
applicability context, or relationship family. Relationship absence produces a
normative negative conclusion only from compatible `complete` coverage.

## Correspondence revisions

An `elements.correspondence/2.0` record has a stable
`correspondence_id`, immutable exact `revision_id`, contiguous revision, content witness,
and recording time. It pins:

- exact planned node assertion identity, revision identity, and witness;
- selected observed semantic Element identity, or all unresolved candidates;
- applicability and semantic observation plane;
- observed snapshot;
- matching mechanism and the evidence it used;
- each candidate's compatible, stale, incompatible, or conflicting disposition,
  plus ambiguity and optional confidence;
- analyzer versions; and
- relevant relationship-type definition revisions and content witnesses.

Changing a selector, snapshot, applicability, type definition, candidate set,
or chosen primary counterpart appends a correspondence revision.

Within the same project, applicability context, and semantic observation plane,
a current accepted planned Element has at most one primary observed
counterpart, and an observed semantic Element is primary for at most one
current planned Element. A uniqueness conflict is retained as ambiguity; input
order never selects a winner. Fragments and cross-plane generation,
instantiation, and provisioning relationships are not primary counterparts and
are not constrained by this rule.

## Reconciliation records and shared states

`elements.reconciliation/2.0` uses the closed state vocabulary:

- `satisfied`;
- `missing`;
- `violated`;
- `ambiguous`;
- `indeterminate`;
- `stale`;
- `not_applicable`; and
- `superseded`, only for retained historical display.

Each result pins the exact assertion revision and witness, applicable
correspondence revisions, endpoint decisions, snapshot and applicability,
relationship definition revisions, coverage records, analyzer/input
witnesses, and stable reason subcodes. Local node realization and aggregate
conformance are separate results and cannot be collapsed into one boolean.

For a required relationship, absence is `missing` only with compatible
complete coverage; otherwise it is `indeterminate`. For a prohibited
relationship, a witnessed match is `violated`; witnessed absence is
`satisfied` only with compatible complete coverage. Unresolved endpoints are
`ambiguous` or `indeterminate`. Extra relationships and constituents remain
allowed unless an applicable assertion constrains them.

Only accepted, applicable assertion targets participate in normative
reconciliation. A relationship target additionally has one of the two
normative strengths, `required` or `prohibited`; no other relationship strength
gates conformance. Proposed, inferred, deferred, withdrawn, and superseded
assertions are visible but non-gating. `stale` and `indeterminate` are requests
for current evidence, not violations.

## Generalized Element-change anchors

The generalized anchor shape is fixed here so assertion identities are usable
without later reinterpretation, but `elements.change/3.0` is reserved for the
change-ledger follow-up and is not advertised or written by the foundation
capability. That later schema keeps observed before/after state and causal Bead
references as first-class change evidence. It uses separate collections so an
assertion anchor, a reconciliation anchor, and an observed change are not
mistaken for one indivisible tuple.

`planned_assertion_anchors` uses one shape for node, relationship, placement,
and cardinality assertions:

```json
{
  "assertion_id": "assertion:api-storage",
  "assertion_revision_id": "assertion-revision:api-storage:2",
  "assertion_kind": "relationship",
  "assertion_content_witness": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}
```

`reconciliation_anchors` contains exact reconciliation revision identities and
content witnesses. `affected_observed_targets` contains a tagged
`element` or `relationship` identity and at least one of
`before_state_witness` and `after_state_witness`. Planned assertion and
reconciliation anchors are optional, but every included anchor is a complete
exact-revision tuple and all anchors resolve within the change's project and
applicability.

A planned assertion anchor states which accepted architecture decision the
change intended to address; it does not claim that the decision is satisfied
or that a Goal is fulfilled.

The v5 planned-Element/binding anchor tuple in `elements.change/2.0` remains
readable. Migration may emit an additional v6 change record or an auditable
projection, but never replaces or edits the v2 bytes.

## Authority boundaries

| Authority | May appear in Elements v6 records | Must remain provider-native |
| --- | --- | --- |
| Elements | Assertion identity/revisions/lifecycle/applicability; observed graph; relationship definitions and coverage; correspondence; reconciliation; immutable change history | Nothing in another provider is inferred from Elements state. |
| Goals | A Goal may point to an Elements assertion through its own `planned_architecture_refs` | Goal identity, positive/negative intent, criteria, relevance rationale, evidence, and fulfillment assessment |
| Beads | Typed `realization_work_refs` and causal change `bead_refs` using reference envelope 4.0 | Work lifecycle, status, priority, assignment, dependencies, readiness, and closure |
| Rosetta | Acquisition witnesses may identify a Rosetta retrieval result | Native association, architecture, Goal, work, conformance, execution, or approval authority |
| Viewer | No canonical viewer-owned semantic field | Presentation state, selected lens, expansion, cache, and interaction |
| Analyzer | Observation provenance, exact analyzer version, input and snapshot witnesses | Planned intent and final conformance |

An Elements core record containing Goal fulfillment, a copied Goal criterion,
Bead status, Bead dependency state, Rosetta ranking as truth, viewer cache state
as authority, or analyzer-owned final conformance fails with
`foreign_authority_field`. The permitted Bead references do not imply that a
closed Bead satisfies an assertion. Goal-to-assertion relevance belongs on the
Goal record, not as a reverse native field on the Elements assertion.

## Retention, migration, and amendments

Retained v6 revisions are append-only. A stable identity's revisions start at
one and are contiguous. A later revision never changes the bytes or witness of
an earlier revision. Withdrawal, replacement, not-applicable, supersession,
correction, invalidation, and staleness are explicit later records or
action-specific amendments.

Migration from v5:

1. reads and validates retained v5 bytes without modifying them;
2. emits deterministic source identity and witness in each v6 migration
   provenance record;
3. produces the same v6 identities and witnesses on repeated dry runs;
4. fails identity or witness collisions explicitly;
5. reports unsupported legacy records without dropping them; and
6. validates that v5 readers can still recover every original v5 revision and
   exact change anchor.

Unknown namespaced relationship types follow the retention policy above.
Unknown assertion kinds, core fields, lifecycle values, strengths, coverage
states, and reconciliation states do not: they are malformed for this schema
version and fail deterministically.

## Remaining policy choices resolved for the initial v6 release

All Specification 6 deferred decisions are resolved as follows:

1. The core registry names and membership are the twelve
   `elements.core/*` definitions listed above.
2. Planned assertions use one common retained record with a tagged `target`
   subtype.
3. A migrated node assertion reuses its v5 `planned_element_id` exactly.
4. Cardinality uses inclusive integer minimum/maximum bounds plus an explicit
   open or exhaustive membership flag scoped to a type or family.
5. Relationship registries federate by provider-controlled namespace and exact
   witnessed definition revisions; Elements alone controls `elements.core/`.
6. Cross-family applicability fields live in `ApplicabilityContext`;
   relationship-specific fields live only in namespaced extensions.
7. Generalized Element-change anchors use separate observed-target,
   planned-assertion, and reconciliation collections with exact revision
   witnesses as defined above.
8. The initial v6 provider produces conformance findings only. Commit, review,
   and release gating are consumers' policies and are not persisted as
   Elements truth.
9. Acceptance requires an explicit digest-bound review operation attributed to
   a human or a separately configured authorized actor. Merely proposing,
   generating, importing, or viewing an assertion cannot accept it.
10. `preferred` is excluded from the v6 strength enum. A future non-gating
    preference requires a separately versioned schema addition.

These choices preserve the v6 open-world model: only scarce, explicit,
accepted constraints narrow implementation freedom, and insufficient evidence
remains visible rather than being turned into a false finding.
