# Architecture-local Strands

Architecture strands are versioned, transport-neutral evidence groupings that
connect Elements owned by this architecture engine. They do not connect
executions, goals, context fragments, clients, Beads, or opaque cross-domain
objects.

The canonical Rust contract is `elements_core::ArchitectureStrand`. Its current
version is `elements.architecture-strand/1.0`.

## References and ownership

Each member contains exactly one canonical `element_id`, a typed architecture
role, an explicit position, and architecture-local provenance. Strand kinds are
limited to dependency, reconciliation, policy, and change evidence.

Every member identity must resolve in the architecture catalog. A strand may
group evidence but cannot assert an arbitrary predicate or store authoritative
reverse links; reverse dependencies are computed from canonical directed
architecture relationships.

## Ordering and provenance

Every member has an explicit numeric `position`; input array order has no
semantic meaning. Canonicalization sorts by position and then typed reference.
Positions and typed references must both be unique within a strand.

Membership provenance is typed as deterministic, declared, inferred, or
imported and includes a required producer. Roles are the closed set `subject`,
`dependency`, `evidence`, and `replacement`.

## Compatibility and validation

Consumers reject unsupported versions, unknown fields, empty required values,
empty strands, duplicate positions or Elements, and unknown Elements. The
fixture at
`crates/elements-core/testdata/strands/v1/shared-strand.json` covers
architecture-local member semantics, deliberately uses non-canonical input order, and is
exercised by serde round-trip and deterministic canonicalization tests. Legacy
execution, client, and context-fragment reference shapes are rejected.
