# Enrichment parity fixture

This fixture pins the Go/Rust enrichment denominator and presentation-export
contracts. `expected-progress.json` was captured from the Go viewer's
`enrich pending --scope files --summary` and `enrich dashboard --scope files`
over `scaffold.jsonl` plus `annotations.jsonl`: three file elements, zero
complete, one partial, and two missing. The Rust suite compares both its compact
progress and rich actionable view to those values.

`import-aliases.jsonl` exercises Go-compatible top-level AI aliases, path-to-ID
resolution, and a duplicate canonical ID after resolution. The suite also
checks alias conflicts, dependency/reverse-dependency request context, stale
source detection, orphan diagnostics, deterministic presentation output, and
the byte-level Go merge golden at `../merge/expected.jsonl`.

`intent.jsonl` declares application/domain layers and forbids the fixture's
observed `a -> b` import, providing a deterministic violated reconciliation and
policy result for the authoritative-semantics review workflow.

Go capture commands:

```text
archv enrich pending --scaffold scaffold.jsonl --file annotations.jsonl --scope files --summary
archv enrich dashboard --scaffold scaffold.jsonl --file annotations.jsonl --scope files
archv merge --scaffold ../ccsm/minimal.jsonl --annotations ../merge/annotations.jsonl --out ../merge/expected.jsonl
```
