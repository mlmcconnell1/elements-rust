# Cargo workspace architecture

R0 starts with four crates and one dependency direction:

```text
elements-schema <- elements-core <- elements-app <- elements-cli
```

- `elements-schema` owns versioned wire records, identity value types, and validation.
- `elements-core` owns JSONL loading, normalization, indexes, graph algorithms, and
  policy/layer/rollup query data.
- `elements-app` owns transport-independent queries, filters, bounded result types,
  input discovery, and stable error mapping.
- `elements-cli` owns argument parsing, process I/O, diagnostics, and exit status.

The future long-lived session server will depend on `elements-app`; it will not
reimplement CLI semantics. Extractor, protocol, and specialized integration
crates are added when R1/R2 require independent dependency boundaries. Keeping
R0 compact avoids mirroring the Go repository's package layout without evidence.

Canonical output must never depend on hash-map iteration or graph-library node
order. Core collections use ordered structures or explicit final sorting.

## System v4 identity boundary

`elements-schema` exposes the system specification version 4 external-reference
envelope and the Elements project metadata contract. Native and project IDs are
opaque: they are non-empty, contain no control characters, and retain punctuation
without splitting, trimming, case folding, or normalization. Omitted `project_id`
means the current logical project; explicit IDs qualify cross-project targets.
Repository paths, worktrees, branches, and remotes are never project identities.

Element change provenance accepts only `provider: "beads"` with
`record_kind: "issue"`. The kind is pinned to Beads' authoritative `Issue` native
record and is independent of its mutable `issue_type` values such as `task` or
`feature`. Reference writes are locally validated and remain valid when the Beads
provider is unavailable; resolution is a separate concern.

The change-ledger implementation follows the same dependency direction. Schema
defines immutable `element_change` and `change_amendment` records. Core replays
them, rejects broken forward references and cycles, derives effective corrected
views, and retains Element tombstones. Application services perform fully
validated durable file appends and filtered inspection. The CLI only maps the
`change append|inspect|correct|invalidate|supersede` transport surface onto those
services.
