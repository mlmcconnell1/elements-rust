# Cargo workspace architecture

R0 starts with four crates and one dependency direction:

```text
arch-schema <- arch-core <- arch-app <- arch-cli
```

- `arch-schema` owns versioned wire records, identity value types, and validation.
- `arch-core` owns JSONL loading, normalization, indexes, graph algorithms, and
  policy/layer/rollup query data.
- `arch-app` owns transport-independent queries, filters, bounded result types,
  input discovery, and stable error mapping.
- `arch-cli` owns argument parsing, process I/O, diagnostics, and exit status.

The future long-lived session server will depend on `arch-app`; it will not
reimplement CLI semantics. Extractor, protocol, and specialized integration
crates are added when R1/R2 require independent dependency boundaries. Keeping
R0 compact avoids mirroring the Go repository's package layout without evidence.

Canonical output must never depend on hash-map iteration or graph-library node
order. Core collections use ordered structures or explicit final sorting.
