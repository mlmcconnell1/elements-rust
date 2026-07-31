# Core Elements lifecycle self-host audit

Status: current qtx.3 product-level conformance and self-host observation audit.

Audit date: 2026-07-31.

## Scope and authority

This audit exercises the primary CLI described in
[`../elements-lifecycle.md`](../elements-lifecycle.md). It does not use the
retired intent, robot, automation, or task-interpretation surfaces.

- Goals remains authoritative for desired behavior, negative intent,
  acceptance criteria, evidence, and fulfillment.
- Elements is authoritative for the reviewed v6 architecture stream,
  regenerable observations, persistent structural identity, reconciliation,
  impact, and immutable Element-change provenance.
- Beads remains authoritative for realization priority, assignment,
  dependencies, readiness, and closure.
- Rosetta may read the three authorities for orientation but does not mutate or
  replace them.

No result below claims Goal fulfillment, Bead completion, commit policy, or
release authorization.

## Isolated lifecycle matrix

`crates/elements-cli/tests/lifecycle_workflows.rs` runs six independent
temporary repositories through the real `elements-rust` binary:

| Scenario | Executable proof |
| --- | --- |
| Greenfield skeleton growth | exact retry-safe `init`; explicit scaffold writes; proposal and acceptance through `plan`/`approve`/`apply`; accepted v6 record visible to conventional reconciliation; bare reconcile byte-for-byte read-only; explicitly selected ephemeral explanation |
| First untracked brownfield delta | existing and added observations remain allowed with no assertions; only explicit scaffold refresh changes observations; an accepted assertion constrains reconciliation; missing and stale observation projections remain typed, non-gating, and conservative |
| Transformative reuse | retained file identity stays stable; a uniquely witnessed rename rotates the old locator into aliases; removed source is preserved outside the repository; an `action:"delete"` Element change retains the old ID and before-state witness as a tombstone |
| Steady-state managed evolution | accepted reviewed architecture remains byte-stable across impact analysis and observation refresh; a managed `elements.change/3.0` record retains exact observed evidence and a causal Bead reference without changing Bead state |
| Architecture-preserving refactor | multiple file moves retain persistent IDs and locator aliases without creating an architecture mutation; equal-content current files remain distinct and are never collapsed by fingerprint matching |
| CI/release verification | `scaffold --check` and bare reconciliation leave `.elements` bytes unchanged; the fixture accepts only the closed typed state vocabulary and applies its own policy to `hard_gate`; Elements emits no commit or release policy |

The suite also validates every strict node, relationship, placement, and
cardinality request in `docs/examples/elements-lifecycle/`.

## Lifecycle gaps found and corrected

The first end-to-end run found that primary review and conventional
reconciliation selected different retained paths. `init` created canonical
`.elements/elements.v6.jsonl` and `reconcile` read it, while
`plan`/`approve`/`apply` appended native v6 assertions to compatibility-only
`.elements/elements.intent.jsonl`. An application receipt could therefore say
`applied` while the accepted assertion remained invisible to the primary
reconciliation workflow.

The primary planned-assertion store now selects
`.elements/elements.v6.jsonl`. The compatibility v5 intent stream remains
separate and is not created by a new primary-v6 review flow. The greenfield
test proves the accepted revision is present in canonical v6 authority and
produces ordinary reconciliation projections.

The move-heavy scenarios also found that scaffold always supplied an empty
registry fingerprint, so a file move minted a new identity. Scaffold now uses
the exact source-content witness as a move hint only when it is unique among
the files in that extraction. This preserves a uniquely witnessed move while
ensuring two current files with identical contents retain different IDs.

## Self-host retained architecture

The canonical authored stream contains 91
`planned_architecture_assertion` records. All 91 are accepted migrated
assertions:

- 36 required node assertions;
- 10 unasserted node assertions; and
- 45 placement assertions.

The stream contains no reviewed `correspondence_revision`. That absence is
material. The canonical observation projection can prove current source and
semantic structure, but an observed path, name, kind, or candidate is not
automatically an accepted primary counterpart for a migrated planned identity.
No accepted assertion therefore gains a reviewed current endpoint merely
because scaffold observed similar repository structure.

After the final explicit self-host scaffold refresh, bare conventional
reconciliation reported `freshness.status:"current"` and left every `.elements`
byte unchanged. The bounded first response reported 137 total reconciliation
projections. Its returned projections were non-gating `indeterminate` results
with `subcode:"endpoint.no_current_counterpart"`. This is the honest result:
semantic observations are composed and current, while the exact
planned-to-observed correspondence decision is unavailable.

Thus none of the 91 accepted migrated assertions becomes satisfied or violated
from observation similarity alone. Future evidence-bearing results require
reviewed correspondence revisions with exact planned revision, observed
element, snapshot, applicability, analyzer, and witness inputs. Until then,
incomplete endpoint evidence remains indeterminate rather than being promoted
to intent or confirmed absence.

## Canonical observation artifact and bounds

The final explicit refresh generated both CCSM and native-v6 observations from
one extractor run. The canonical v6 artifact has the following measured
shape:

| Measure | Final value |
| --- | ---: |
| Snapshot ID | `snapshot:7ab45613a538acfa3f1bb3900a4b681276626aa14bbc70e5f190bb3ee9777f9b` |
| Artifact SHA-256 | `b62ac7b4d36a6995e53405ac9dd7d55392e84f707f3a6b11c566a1f7fe876a25` |
| JSONL records | 13,896 |
| Artifact bytes | 23,393,147 |
| Maximum JSONL record bytes | 1,903 |
| Relationship definitions | 12 |
| Lens definitions | 7 |
| Observed Elements | 6,478 |
| Observed relationships | 7,387 |
| Coverage records | 12 |

Every snapshot-bearing record carries one compact aggregate source witness.
The projection contains one unique non-null snapshot ID and one unique
aggregate input witness, rather than repeating a per-file witness list in
every record. Relationship and lens definitions are snapshot-independent.

Workflow output remains independently bounded to at most 128 items, 256 KiB,
and approximately 64 Ki tokens per page. The self-host default used the
smaller 32-item, 64 KiB, approximately 16 Ki-token bounds and returned an
opaque continuation plus an exact omission count.

## Commands and verification

The final dogfood sequence is:

```bash
elements-rust scaffold --repo .
elements-rust scaffold --repo . --check
elements-rust reconcile >self-host-reconcile.json
jq '{freshness, page,
     states: [.items[] |
       select(.kind == "reconciliation_projection") |
       {state: .value.record.state,
        subcode: .value.record.subcode,
        hard_gate: .value.hard_gate}]}' \
  self-host-reconcile.json
```

Repository-level gates and the exact final measurements are recorded in the
qtx.3 handoff. Bare reconciliation was bracketed by full `.elements` content
digests; the before and after digests were both
`e5a01a386ea473fe8e3f01a28880ddee75c8698055b839cbfbc967d124be402b`.

The final structural review used the same current source witness. `impact`
reported 12 changed files, six resolved changed nodes, six unresolved files,
six affected packages, 11 affected tests, and a bounded blast radius of 74.
`cycles` reported three file-dependency strongly connected components; every
entry was explicitly classified
`file_dependency_scc;not_a_package_cycle;not_a_policy_violation`. `layers`
reported 71 of 139 architectural nodes covered by effective layer assignment
and zero violations.
