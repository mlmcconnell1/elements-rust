# Viewer session protocol 1.x

The Go viewer and Rust engine communicate over stdin/stdout using JSON-RPC 2.0 messages. Each UTF-8 JSON message is framed as `Content-Length: N\r\n\r\n` followed by exactly `N` bytes. Frames larger than 16 MiB are rejected. Stdout is reserved for frames; diagnostics use stderr.

The supported range is protocol 1.0 through 1.2. The language-neutral manifest
is [`protocol/viewer-session-v1.json`](../../protocol/viewer-session-v1.json).
Rust bindings live in `elements-session-protocol`; the Go viewer validates its
bindings against the same manifest.

## Lifecycle and compatibility

The client sends `initialize` first with protocol name, its inclusive
`major.minor` supported range, client identity, and capabilities. The server
selects the highest mutually supported version and returns it as
`negotiated_version`. With no intersection it returns error `-32003` and
`data.kind=incompatible_protocol`, including its supported range in `details`.
Unknown object fields and unknown advertised capabilities are ignored, so
optional fields, methods, events, and error data may be added compatibly.
Removing or changing existing fields, meanings, method names, framing, or
error codes normally requires a new major protocol version. The 2026-07-29
product-boundary simplification is an explicit compatibility exception:
generalized policy/automation methods and task-bearing workflow operations were
retired under an owner-approved consumer-migration waiver. The manifest and
negotiated capabilities are authoritative for the reduced surface.

Protocol 1.0 remains a supported compatibility surface. A 1.1 peer may
negotiate down to 1.0 and continue using the 1.0 methods and legacy planned
architecture projection. It must not infer any 1.1 behavior from the
application version or from a method name appearing in the manifest.

Protocol 1.1 added optional Specification 5.0 projection fields and methods.
Those methods remain explicit legacy recovery routes, but their retired
capability flags are no longer advertised by the current server:

| Capability | Contract when advertised | Current server state |
|---|---|---|
| `planned_architecture_v5` | `view/planHierarchy` and `view/planNode` expose the current retained `elements.intent/3.0` revision, the singular primary-realization assessment, and the witnessed authoritative inputs used for that assessment. | Retired from the active handshake; methods remain callable after a 1.1 negotiation. |
| `element_change_history` | `view/elementChange` resolves an immutable Element change with exact observed-state and applicable planned-revision and realization-binding anchors. | Advertised after a 1.1 negotiation; false after a 1.0 negotiation. The result includes a SHA-256 witness, causal Bead references, lifecycle state, and the original and effective records. |
| `plan_migration_audit` | `analysis/planMigrationAudit` classifies legacy plans without writing records or inventing a decomposition. | Retired from the active handshake; the method remains callable after a 1.1 negotiation. The bounded result retains source identity and migration witnesses across all seven closed dispositions. |

`element_change_history` remains an active independent capability. Schema
entries for legacy methods in the language-neutral manifest reserve and type
the recovery surface; they are not an active availability assertion.

After a 1.0 negotiation, `view/planHierarchy` and `view/planNode` remain
available but return only their legacy 1.0 fields. They do not expose current
plan revisions, content witnesses, primary-realization state, authoritative
inputs, or the other v5-only fields. `view/elementChange` and
`analysis/planMigrationAudit` are unavailable at 1.0 and return JSON-RPC
`-32601` with `data.kind=unsupported_protocol_method`. The error details name
the method, its required capability and version, and the negotiated version.
This rejection happens before request parameters or repository state are
evaluated.

The retained v5 plan methods resolve a living planned identity to its current
retained revision and project one singular primary correspondence result. The result distinguishes
`missing`, `realized`, `ambiguous`, and `overlap`; only `realized` carries the
ordinary primary observed counterpart. Composed plans have no direct primary
counterpart. The authoritative input projection identifies the exact planned
revision and binding, scaffold content, legacy applicability context, and
freshness used by Elements. It never treats Goal assessment, Bead status,
planning/work references, or agent completion claims as realization inputs.
The retired `planned_architecture` and `planned_architecture_v5` flags are
accepted when decoding older payloads but are never serialized in a current
initialize response.

Protocol 1.2 negotiates the registry-derived native operation surface. The
default handshake advertises the native Specification 8 working-intent,
correspondence, reconciliation, structural, and change-history operations;
`planned_architecture`, `planned_architecture_v5`, `plan_migration_audit`, the
retired v6 capability fields, and the nested `workflows_v6` capability are not
part of the current `ServerCapabilities` contract.

The former Specification 6 workflow methods remain available only as explicit
recovery routes for controlled legacy inspection:

| Capability | Method | Request operation |
|---|---|---|
| legacy workflow | `workflow/proposeArchitecture`, `workflow/reviewArchitectureProposal` | explicit v6 review recovery |
| legacy workflow | `workflow/reconcile`, `workflow/explainViolation`, `workflow/showLens` | explicit v6 projection recovery |

Protocol 1.2 also advertises `structural_registry_version` and a bounded
`structural_operations` collection. Each entry's `canonical_transport` is an
executable dotted session route, such as `session:structural.node`; the server
does not advertise registry entries for which the session adapter has no
handler. The older slash-delimited spellings remain hidden, deprecated aliases
while consumers migrate. Structural aliases dispatch to the same handler.
The former `view/planHierarchy`, `view/planNode`, assertion-query, lens, and
retained-reconciliation routes are explicit compatibility/history views. They
are separated from the native v8 operation list and do not participate in
working-intent view or reconciliation results. Canonical native routes are
unavailable when the negotiated version is below 1.2.

The canonical assertion routes resolve `.elements/elements.v6.jsonl` and
`.elements/elements.changes.jsonl` from the repository authority established by
`session/open`; the viewer does not read or parse those authorities. An
optional inline authority exists for isolated callers and conformance tests.
Results use `elements.architecture.assertion-query/1.0` and pair each exact
current raw assertion (or exact unplanned observed record) with a typed
projection. Projection fields distinguish required, prohibited, unconstrained,
and not-applicable relationships; local and aggregate reconciliation; all
coverage-aware evidence states; open-world unplanned constituents; and
presentation-only level-skip ellipses without prose parsing. Root and child
queries expose exact child counts, use the registry's 128-item bound, and
reject ellipsis identities as focus targets. Each projection preserves
`total_children` and also reports `constituent_children` and
`constraint_children`. Constituent counts include planned constituents,
open-world unplanned constituents, and level-skip ellipses because all three
are rows the constituent hierarchy can reveal; constraint counts include only
`planned_constraint` rows. Counts are computed after the request's authority,
applicability, lifecycle, presentation-kind, relationship, evidence, and focus
filters, but before response pagination. The request's `parent_id` selects the
rows returned and is replaced by each projected row's identity when counting
its children. Consequently, zero means a child request for that category with
the same effective filters cannot reveal a row, regardless of page size or
page token.

`architecture.reconciliation.list` exposes the exact retained Specification 6
reconciliation records through the same repository or optional inline
authority. Filters address exact reconciliation and planned-assertion revision
IDs, typed aspects, and typed states. Each row also carries the stable
`hard_gate` classification, while paging remains bounded to 128 records.

The server omits all 1.2-only capability fields after a 1.0 or 1.1
negotiation, preserving the exact legacy initialization result shape. It
rejects every 1.2-only method with `-32601` and
`data.kind=unsupported_protocol_method` before parsing parameters, resolving a
session, or reading repository/provider state.

Every workflow method uses `V6WorkflowParams`. The caller supplies the typed
`elements.workflow/2.0` request. For `architecture.explain`, when both inline
v6 and Element-change record sets are omitted, the server resolves the
production repository authority established by `session/open`. Isolated
callers and conformance tests may supply both collections inline; an explicit
empty array is authoritative empty input. Other workflow routes continue to
require both inline collections. Supplying only one collection is a
structured, retryable `not_found` degradation rather than silently mixing
authorities.
The request's `operation` must match the method; a mismatch is a structured
`invalid_input` error. Inline records use the same strict decoder as the CLI
loader, including `unsupported` schema and invalid change-history errors. The
adapter delegates directly to the transport-independent Elements workflow
service, so continuation tokens, bounds, freshness, evidence, and authority
labels are identical to CLI/service execution. Supplied records are never
persisted, and workflow execution does not write to Goals, Beads, Rosetta, or
any other provider.

### Projection-v2 cutover and rollback

The transport protocol remains `elements-viewer-session` 1.2; the breaking
change is isolated to the payload families. A protocol-1.2 server advertises
`projection_contracts` containing both `elements.structural-response/2.0` and
`elements.workflow/2.0`. The paired viewer requires both values before binding
structural operations. If either is absent, it stops with the typed
`operation_registry_invalid` diagnostic instead of decoding the old shape as if
it were current. Protocol 1.0 and 1.1 initialization remains legacy-shaped and
does not advertise the v2 capability.

The release unit is the viewer/engine pair recorded in `compatibility.json`.
To roll back, stop the viewer, restore the previous paired archive (including
its pinned engine), and rerun the normal clean-install smoke test; do not mix a
pre-cutover viewer with a v2 engine or vice versa. The compatibility ledger and
fixture matrix are the approval record for promoting a later pair.

`change.inspect` accepts both `elements.change/2.0` and
`elements.change/3.0`. The projection retains exact typed applicability and,
for v3, observed targets plus planned-assertion, correspondence, and
reconciliation anchors. It also returns bounded full original/amendment
records in append order. Continuation tokens are bound to both the selected
change identity and its source-history witness, so a changed history yields a
retryable `stale_state` instead of mixing pages. `bead_refs` are explicitly
causal change metadata only; they never become architecture evidence or imply
completion.

After initialization, `session/open` loads an input and returns an opaque session ID, a monotonically increasing revision, and the optional stable `project_id` read from repository metadata. The server never derives project identity from a path or Git state. Read responses include the revision that produced them. Refresh and other mutations publish `session/revision`; `session/invalidated` tells the viewer to discard cached data. A request that requires a current view may carry a revision and receives `revision_conflict` when stale.

Long lists use `page_size` and an opaque `page_token`, returning `items`, `revision`, and optional `next_page_token`. Tokens are scoped to the request, session, and revision and become invalid after revision changes.

`view/hierarchy` returns the primary source-containment tree when the dataset
contains directory Elements. The root page contains the codebase Element, whose
canonical primary parent is absent; subsequent pages follow primary `physical`,
`package`, and `file` containment through directory/package transitions. A
missing `parent_id` requests this root page. An empty `parent_id` is not a root
alias and is rejected as an invalid Element identity. Secondary semantic
containment, including Rust crate-target and module views, does not create a
second source-tree parent. Older datasets without directory Elements retain
their package-root and Rust target/module presentation for compatibility.
Every row reports `total_children` and `children_truncated`, so clients can
distinguish leaves from deliberately bounded rows without reconstructing
containment. Root and child requests use revision-bound opaque pagination, with
a maximum of 200 rows per page. Across a complete projection, a canonical
Element ID appears at exactly one tree position: never both on the root page and
again as a child of its primary parent.

Directory rows are otherwise ordinary typed view nodes: `view/node`,
`view/search`, and `view/graph` preserve `kind: "directory"`, exact
repository-relative `path`, empty language where no language is meaningful,
and the primary parent identity. The default graph filter includes directories;
explicit kind filters may include or exclude them without reclassifying them as
packages or files.

Both `structural.graph` and its `view/graph` alias select a deterministic
neighborhood from `root_id`, `depth`, and the view filters, then page one item
stream: the first sorted node, all sorted dependencies, the remaining sorted
nodes, and all sorted containments. Relationships occur exactly once in this
stream, including parallel records; consumers must preserve their multiplicity.
Node records owned by the stream have `page_role: node_page`. A relationship's
endpoints are repeated as needed with `page_role: relationship_endpoint`;
merge nodes by ID without counting these repeats as additional selected nodes.
`returned_nodes` counts only owned nodes. The three totals describe the full
selected graph, independently of page size. `page_size` bounds owned items
(nodes plus relationships); repeated endpoints also count against the byte
budget. Pages may contain only relationships and their endpoint context.

Outer `boundary_node_ids` and `data.page_boundary_node_ids` identify references
absent from the page's owned nodes, including primary parents. Primary-parent
references can resolve on other pages without recursively including ancestors.
These page boundaries do not expand the query scope. Session queries select an
induced graph and omit primary parents outside that scope. The CLI can retain
query-boundary context, distinguished by `scope_role: boundary`; page roles
remain independent of query scope.

Opaque continuations bind the revision, complete query, projection settings,
exact snapshot, and result witness. Changed queries or snapshots fail with
`stale_state`; malformed and obsolete numeric `graph-v1` tokens are rejected.
Each page exposes `result_witness`, `truncated`, and `next_page_token`.

The client may send `$/cancelRequest` with the original string or integer request ID. Cancellation is best effort: a response that won the race remains valid; otherwise the server returns `request_cancelled`. Progress notifications use `$/progress` and are enabled only when negotiated.

The server reads transport frames concurrently with ordered request execution. A bounded 64-request queue applies backpressure while preserving mutation and event order. Cancellation notifications bypass that queue into a bounded registry, suppress queued work, and are checked during search plus before every read response; the server therefore advertises `cancellation: true`. A response that was already written still wins the race, so clients must also ignore stale query or revision responses.

Execution remains ordered rather than running semantic reads concurrently against a changing model. Refresh, shutdown, and their events cannot overtake earlier requests. Shutdown waits for preceding work (or its cancellation response), replies, then accepts `exit` and terminates the reader cleanly.

Shutdown is two phase: the client requests `shutdown`, waits for its response, then sends the `exit` notification and closes stdin. An `exit` received before shutdown emits a `session/diagnostics` event with code `exit_before_shutdown` and the server continues serving; requests other than `exit` after shutdown receive `invalid_request`. The production entry point is `elements-rust session`; its stdout contains frames only.

## Typed surface

Version 1.0 defines hierarchy, node, graph neighborhood/path, search, available
filters, cycles, hotspots, layers, impact, legacy planned architecture and
reconciliation, provenance, and refresh requests. Events cover
initialization/progress, model and freshness changes, diagnostics,
reconciliation changes, and refresh completion.

Version 1.1 retains that surface and, when each capability is advertised, adds
the v5 projections described above. Planned architecture reconciliation remains
Elements-owned and reports architecture realization, conformance, applicability,
and freshness only. It never imports Goal fulfillment or Bead status as an
authoritative realization input.

Version 1.2 retains both legacy surfaces and adds the capability-gated
Specification 6 workflows described above. Negotiating 1.2 does not combine
otherwise independent record, migration, change-anchor, lens, contract, or
workflow capabilities.

Every failure is a JSON-RPC error with stable numeric `code`, a human-readable
`message`, and optional structured `data` containing a stable `kind`,
`retryable`, and optional `details`. Clients must branch on the negotiated
version, capability values, and structured error data rather than human prose.
