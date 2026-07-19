# Merge Presentation Export

The Rust engine owns the canonical presentation export used by `merge`:

```text
elements-rust merge --scaffold .elements/elements.scaffold.jsonl \
  --annotations .elements/elements.annotations.jsonl \
  --out .elements/elements.merged.jsonl
```

This output is not a canonical CCSM dataset. Each JSONL line pairs a complete
canonical element with its optional source annotation in separate `element`
and `annotation` objects. It excludes topology records and never folds semantic
fields into deterministic facts, so provenance remains explicit.

Records are sorted by canonical element ID. Scaffold and annotation inputs are
fully decoded and validated before any output is written. Missing annotation
sidecars are treated as empty; duplicate or malformed annotations fail; orphan
annotations are sorted, skipped, and reported as warnings.

File output uses a synchronized temporary sibling and atomic rename, preserving
an existing destination when input validation fails. `--out -` writes only
JSONL to stdout; warnings and diagnostics stay on stderr. This makes stdout safe
for pipelines while retaining the required file-oriented Go command behavior.

`testdata/merge/annotations.jsonl` and `expected.jsonl` pin the minimal Go
presentation shape byte-for-byte, including element ordering, canonical
provenance, optional annotation omission, and orphan handling.
