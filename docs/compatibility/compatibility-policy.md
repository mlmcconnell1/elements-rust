# Compatibility Policy

## Purpose

This document defines compatibility between the two elements applications:

- `elements-rust` is the authoritative architecture engine and agent-facing command-line application.
- `elements-viewer` is the Go human-facing terminal viewer.

Compatibility means preserving observable product contracts where they remain useful. It does not mean translating Go implementation details into Rust or maintaining two independent definitions of architectural meaning.

## Ownership Boundary

### Rust owns architectural meaning

`elements-rust` is authoritative for:

- record schemas, validation, normalization, and stable identities;
- registry and alias resolution;
- extraction and deterministic facts;
- annotations, provenance, applicability, and freshness;
- observed-versus-intended reconciliation;
- policies, violations, architecture assessments, and bounded architecture context;
- canonical graph construction and graph analysis;
- impact analysis;
- machine-readable robot, JSON, JSONL, session-protocol, and future MCP output.

The Rust engine is the only component that decides what a record means, which input wins during composition, whether a result is stale or applicable, or what architectural conclusions follow from repository data.

### Go owns human interaction

`elements-viewer` owns:

- terminal lifecycle, rendering, and layout;
- keyboard and navigation workflows;
- hierarchy expansion and selection;
- interactive search entry, highlighting, and result navigation;
- display filters and presentation sorting;
- visual graph layout, diffs, reconciliation, and diagnostics.

The viewer may build transient lookup tables and derive presentation state from Rust responses. It must not independently resolve identities, merge semantic records, infer layers, evaluate policies, reconcile intent, determine freshness, or recompute canonical analyses. If the core is unavailable, an offline viewer may display a previously generated snapshot only when it clearly identifies that view as read-only and potentially stale; it must not silently fall back to separate Go semantics.

## Compatibility Tiers

Every migrated command, protocol method, artifact, and fixture is assigned one of the following tiers. The tier is part of its acceptance criteria.

### Tier 1: Byte compatibility

The Rust output must match the Go reference byte for byte for the same normalized inputs and environment. This includes whitespace, key order, record order, numeric representation, and trailing newlines.

Use this tier only where exact bytes are a public or operational contract, such as golden JSONL artifacts consumed by line-oriented tooling or explicitly stable snapshots. Volatile values such as timestamps must be eliminated, injected, or normalized before comparison.

### Tier 2: Semantic compatibility

The Rust and Go results must represent the same information and behavior, but serialization details may differ. Comparisons parse and normalize output before checking:

- record and edge identity;
- field values and omission/null meaning;
- ordering where the contract says ordering is significant;
- errors, exit status, and side effects;
- filtering, truncation, and pagination behavior.

Object key order and insignificant formatting are not compatibility failures. Semantic compatibility is the default tier for migrated headless behavior.

### Tier 3: Intentional deviation

Rust may deliberately differ when the Go behavior is obsolete, ambiguous, defective, nondeterministic, or conflicts with the new ownership boundary. Each deviation must be recorded before acceptance with:

- the affected command, method, artifact, or scenario;
- the observed Go behavior;
- the Rust behavior and rationale;
- compatibility and migration impact;
- tests that lock in the chosen Rust contract;
- the approving decision and date.

An unexplained mismatch is a defect, not an intentional deviation.

## Protocol Versioning

The long-lived Rust session protocol uses explicit version negotiation during initialization.

- Protocol versions use `major.minor` numbers independent of application release versions.
- A major change is one that an older peer cannot safely interpret, including removed methods or fields, changed field meaning, changed identity semantics, or incompatible framing.
- A minor change is backward-compatible, including additive optional methods, events, capabilities, enum values handled as unknown, or fields with defined defaults.
- Initialization exchanges protocol range, application version, and capabilities. The peers select a mutually supported version or fail with a structured incompatibility error.
- Optional behavior is capability-negotiated; version numbers alone must not imply support.
- Listing an optional method or schema in the language-neutral manifest reserves
  and types the surface but does not advertise runtime availability. A client
  calls that surface only when the negotiated protocol version and its specific
  capability permit it.
- A server capability is a positive behavioral assertion, not a roadmap flag.
  The server advertises it only when the authoritative projection, validation,
  structured errors, and required freshness/applicability behavior are
  implemented.
- Requests and responses derived from repository state carry a model revision so the viewer can discard stale results.
- Unknown optional fields must be ignored. Unknown required methods, required capabilities, or incompatible major versions must fail explicitly.

Protocol messages are defined in a language-neutral specification with shared fixtures. Go and Rust bindings must conform to that specification rather than evolving independently.

Protocol 1.1 preserves the complete 1.0 compatibility surface and introduces
three independently gated Specification 5.0 capabilities:

- `planned_architecture_v5` covers the v5 planned projection and may be
  advertised only when the current retained planned revision, singular
  planned-to-observed reconciliation result, and its authoritative inputs are
  available;
- `element_change_history` covers immutable Element-change resolution with
  exact anchor tuples;
- `plan_migration_audit` covers read-only legacy-plan classification.

No capability in this set implies either of the others. In particular, an
engine may correctly advertise `planned_architecture_v5` while leaving
`element_change_history` and `plan_migration_audit` false. A negotiated 1.1
version without the relevant capability remains unsupported for that optional
operation, while a peer that negotiates 1.0 continues to use the legacy
contract.

The current server advertises all three capabilities after negotiating 1.1 and
advertises each as false after negotiating 1.0. At 1.0, the two planned-view
methods remain available with only their legacy result fields.
`view/elementChange` and `analysis/planMigrationAudit` return JSON-RPC
`method_not_found` (`-32601`) with
`data.kind=unsupported_protocol_method`; structured details identify the
method, capability, required 1.1 version, and actual negotiated version.

## Artifact and Schema Versioning

Canonical artifacts and derived viewer projections declare a schema version. Their versions are independent of the session protocol.

- A major schema version changes identity rules, field meaning, required structure, or other interpretation in a way that cannot be read safely by an older consumer.
- A minor schema version adds optional fields or record kinds with defined unknown-value behavior.
- Readers reject unsupported major versions with a structured diagnostic.
- Readers tolerate unknown optional fields and preserve them when a read-modify-write workflow promises lossless behavior.
- Producers do not emit a newer major version unless explicitly requested or required by the operation.
- Derived view artifacts are disposable and reproducible; canonical input, registry, intent, and annotation records remain the source of truth.

Schema migrations must document forward- and backward-read expectations and include fixtures for every supported major version.

## Determinism and Ordering

Given the same declared inputs, configuration, tool version, and relevant environment, Rust must produce deterministic results.

- Canonical JSONL record order uses stable record identity unless a command documents another primary sort key.
- Nodes sort by canonical ID; edges sort by source ID, target ID, kind, provenance/source, and then a stable final discriminator.
- User-facing ranked results sort by the documented score first and use canonical ID as the final tie-breaker.
- Map and set iteration order must never leak into output.
- Repository paths are normalized to slash-separated, repository-relative form before comparison or sorting.
- Locale, terminal width, filesystem enumeration order, thread scheduling, and hash seeds must not change machine output.
- Floating-point values use a documented representation and tie policy. Tests compare exact serialized values only when byte compatibility is required.
- Timestamps and host-specific paths appear only when part of the contract; tests inject or normalize them.

If Go output is nondeterministic, Rust follows the documented deterministic contract as an intentional deviation rather than reproducing instability.

## Diagnostics and Exit Compatibility

Machine-readable stdout is a strict interface.

- Robot, JSON, JSONL, and session modes write only their declared machine protocol to stdout.
- Human diagnostics and logs go to stderr.
- Session stdout contains framed protocol messages only; logging must never corrupt it.
- Success is exit code `0`. Usage or invalid-request errors, invalid repository data, environmental failures, and internal failures use stable, documented nonzero categories.
- During migration, existing Go exit codes and error categories are preserved at semantic-compatibility tier unless an intentional deviation is approved.
- Compatibility compares error category, exit status, recoverability, and relevant structured data. Human prose may improve unless exact wording is explicitly a byte-level contract.
- Partial output on failure is forbidden unless the command explicitly documents streaming or partial-result semantics.

Session failures use stable structured error codes and data. The viewer must not parse human-readable error text to determine behavior.

## Compatibility Decision Process

1. Inventory the observable Go behavior and identify its consumers.
2. Assign a compatibility tier before implementing or accepting the Rust behavior.
3. Capture representative Go fixtures, including success, malformed input, empty input, boundary size, and failure cases.
4. Implement through shared Rust application services so one-shot CLI and session operations do not develop separate semantics.
5. Run differential tests and classify every mismatch as a Rust defect, a reference-fixture problem, nondeterminism requiring normalization, or a proposed intentional deviation.
6. Record and approve intentional deviations in the compatibility decision log before merging them.
7. Add conformance tests to both repositories when the contract crosses the Rust/Go boundary.
8. Revisit the tier only through an explicit compatibility decision; implementation convenience is not grounds for weakening it.

Decisions that change canonical identity, schema meaning, protocol compatibility, stored artifacts, or established automation require maintainer approval. Lower-risk clarifications may be approved in ordinary review, but must still be documented when they alter observable behavior.

## Release Gates

A migration milestone is compatible only when:

- all in-scope surfaces have an assigned tier;
- differential fixtures pass at that tier;
- every mismatch is resolved or recorded as an approved intentional deviation;
- protocol and schema negotiation tests cover supported and unsupported versions;
- deterministic-output tests pass under repeated and parallel execution;
- stdout, stderr, diagnostics, and exit-status tests pass;
- the current Go viewer successfully consumes the supported Rust protocol and artifacts without implementing fallback architectural semantics.
