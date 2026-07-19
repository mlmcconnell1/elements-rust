# Shared Strands

Shared strands are versioned, transport-neutral threads that connect objects
owned by architecture, execution-lineage, context-provider, and client
subsystems. They carry identity and provenance; they do not copy or redefine
the referenced objects.

The canonical Rust contract is `elements_core::SharedStrand`. Its current contract
version is `1.0`, exposed by `SHARED_STRAND_CONTRACT_VERSION`.

## References and ownership

Each member has a typed `StrandReference`:

- `architecture_element` refers to a normalized model element;
- `execution` refers to an execution-lineage record;
- `context_fragment` refers to provider-owned bounded context;
- `client` refers to an opaque client-owned identity.

The core validates architecture and execution identities because those objects
are engine-owned. Context and client identities remain opaque so the contract
does not couple their lifecycle to one provider, protocol, or viewer.

## Ordering and provenance

Every member has an explicit numeric `position`; input array order has no
semantic meaning. Canonicalization sorts by position and then typed reference.
Positions and typed references must both be unique within a strand.

Membership provenance is `declared`, `derived`, or `imported` and includes a
required source plus optional detail. Roles are non-empty, caller-defined labels
such as `subject`, `inspection`, `context`, or `consumer`.

## Compatibility and validation

Consumers must reject unsupported versions, empty required values, empty
strands, duplicate positions or references, and unknown engine-owned
references. The fixture at
`crates/elements-core/testdata/strands/v1/shared-strand.json` covers all four
reference namespaces, deliberately uses non-canonical input order, and is
exercised by serde round-trip and deterministic canonicalization tests.
