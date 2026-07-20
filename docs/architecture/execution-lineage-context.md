# Architecture Assessments and Agent Context

`elements-core` owns transport-independent contracts for architecture-local
assessments and bounded architecture context. It does not own functional work
execution, goal progress, provider lifecycle, or generic cross-application
lineage. Those records remain with their native provider and may be cited only
through an explicit versioned read contract.

The assessment contract is `elements.architecture-assessment/1.0`; the context
contract is `elements.architecture-context/1.0`. Readers reject unsupported
versions and unknown fields instead of guessing at compatibility.

## Architecture assessments

`ArchitectureAssessmentRecord` is an immutable architecture observation
identified by `assessment_id`. Its sequence provides deterministic ordering;
its typed kind and status capture extraction, reconciliation, policy,
freshness, or annotation conclusions. Every referenced identity is an Element
validated against the architecture catalog. Provenance records how the
assessment was produced without claiming another provider's state.

`ArchitectureAssessmentStore` implementations must:

- reject duplicate assessment IDs and unknown Elements;
- reject blank summaries and producers; and
- return Element assessments ordered by sequence and assessment ID.

There are deliberately no operation, function, input/output, parent execution,
goal, Bead-state, predicate, or reverse-link fields.

## Agent context

`build_architecture_context` accepts architecture-owned candidates from typed
scaffold, annotation, graph, intent, or assessment sources. It validates
referenced Elements and orders candidates by descending priority followed by
Element ID, kind, source, and content. It applies `max_items` and
`max_bytes` strictly; oversize candidates are skipped and never partially
emitted. `ArchitectureContextBundle.truncated` reports whether candidates were omitted.

Typed purposes are limited to inspection, reconciliation, impact assessment,
and enrichment. A context bundle is guidance, never authority for functional
execution or external-domain state.

## Conformance

The `elements-core::lineage` tests cover version rejection, Element validation,
deterministic assessment order, candidate-order independence, strict item and
UTF-8 byte bounds, and stable serde representation. Boundary conformance tests
also reject `goal_refs`, arbitrary predicates, authoritative reverse links,
Bead-closure substitutions, and generic execution or function fields.
