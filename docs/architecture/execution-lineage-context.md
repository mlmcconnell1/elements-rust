# Execution Lineage and Agent Context

`elements-core` owns transport-independent contracts for connecting architecture
elements to execution history and bounded agent context. Adapters may persist
or transport these records through memory, JSONL, a database, a session
protocol, or another service; none of those mechanisms defines the semantics.

The current contract version is `1.0`, exposed as
`LINEAGE_CONTEXT_CONTRACT_VERSION`. Readers must reject unsupported versions
instead of guessing at compatibility.

## Execution lineage

`ExecutionLineageRecord` is an immutable observation identified by
`execution_id`. Its engine-assigned `sequence` provides reproducible ordering
without relying on wall-clock timestamps. Optional parent execution IDs form a
lineage, while `element_ids` connect the observation to normalized architecture
elements. Inputs and outputs are typed artifacts with optional content digests.

`ExecutionLineageStore` is the persistence boundary. Implementations must:

- reject duplicate execution IDs and unknown architecture elements;
- require an existing parent and a child sequence greater than its parent;
- return element history ordered by sequence and then execution ID.

`InMemoryExecutionLineage` is the deterministic reference implementation.

## Agent context

`ContextProvider` supplies candidate fragments but does not decide the final
bundle. `build_context` validates referenced architecture elements, normalizes
provider identity, and orders candidates by descending priority followed by
element ID, kind, provider, and content. It applies `max_items` and
`max_bytes` strictly; oversize candidates are skipped and never partially
emitted. `ContextBundle.truncated` reports whether candidates were omitted.

This split lets source, graph, diagnostic, or lineage providers coexist without
coupling the engine to a particular agent protocol or prompt format.

## Conformance

The `elements-core::lineage` tests cover version rejection, element and parent
validation, deterministic history, provider-order independence, strict item and
UTF-8 byte bounds, and stable serde field/enum representation. New adapters
should run these semantics against their own storage or transport boundary.
