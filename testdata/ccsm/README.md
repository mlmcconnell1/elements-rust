# Pinned Go CCSM fixtures

These records are copied from the canonical Go `arch-viewer` fixtures at the
core-data conformance boundary. `minimal.jsonl` and `declarations.jsonl` are
verbatim fixture streams. `selfhost-slice.jsonl` pins representative records
from the much larger self-host scaffold so the Rust test suite remains small
and hermetic.

Changes to these inputs should be intentional compatibility updates, not
regeneration during a test run.
