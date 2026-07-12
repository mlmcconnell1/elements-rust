# Go compatibility baseline

`capture-go-baseline.sh` builds the reference binary from the current tracked
`arch-viewer` checkout and captures a bounded set of observable contracts. It
does not use an installed `archv`. The script refuses a Go checkout with tracked
changes so the recorded commit identifies the source used to build the binary.

Run it from either repository:

```sh
tools/compat/capture-go-baseline.sh
```

Set `ARCH_VIEWER_GO_REPO` when the Go repository is not the sibling
`../arch-viewer`. Set `ARCHV_COMPAT_OUTPUT` to capture into a scratch directory
for repeatability checks.

Cases are declared in `cases.tsv`. Its tab-separated columns are case ID,
comparison tier, normalization, symbolic working directory, comma-separated
input paths (`-` for none), and arguments. Arguments intentionally contain no spaces inside a
single value; add a more expressive case format before introducing such a case.

The generated manifest records the Go commit and toolchain, reference-binary
hash, exact command, symbolic working directory, input hashes, exit status,
stdout/stderr files and hashes, normalized output, and comparison tier.

Normalization version 1 has two modes:

- `json-v1` sorts JSON object keys with `jq -S`; if a failure has no JSON stdout,
  it captures normalized stderr instead.
- `text-v1` concatenates stdout and stderr after replacing absolute Go and Rust
  repository paths with `<GO_REPO>` and `<RUST_REPO>`.

Raw stdout and stderr are always retained. Normalization never removes fields,
timestamps, ordering within arrays, or diagnostics.
