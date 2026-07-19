# Pinned Go CCSM fixtures

These records are copied from the canonical Go `elements-viewer` fixtures at the
core-data conformance boundary. `minimal.jsonl` and `declarations.jsonl` are
verbatim fixture streams. `selfhost-slice.jsonl` pins representative records
from the much larger self-host scaffold so the Rust test suite remains small
and hermetic.

Changes to these inputs should be intentional compatibility updates, not
regeneration during a test run.

`intent-policy.jsonl` is the language-neutral architecture-intent contract
fixture. It is a separate stream from observed CCSM facts and covers boundaries,
allowed and forbidden relationships, layers, ownership, applicability, source
provenance, and cross-record references.
