# Go compatibility baseline

The Rust shipped-binary candidate uses the exact same 20-case matrix:

```sh
tools/compat/capture-rust-candidate.sh
python3 tools/compat/conformance.py testdata/compat/go-baseline/manifest.json \
  target/compat/rust-candidate/manifest.json
```

Pass an output directory as the first argument, or set `ARCHV_COMPAT_OUTPUT`.

The capture records stdout, stderr, status, input digests, and normalized
artifacts. Its manifest remains independently valid while parity differences
are being resolved.

`capture-go-baseline.sh` builds the reference binary from the current tracked
`elements-viewer` checkout and captures a bounded set of observable contracts. It
does not use an installed `archv`. The script refuses a Go checkout with tracked
changes so the recorded commit identifies the source used to build the binary.

Run it from either repository:

```sh
tools/compat/capture-go-baseline.sh
```

Set `ELEMENTS_VIEWER_GO_REPO` when the Go repository is not the sibling
`../elements-viewer`. Set `ARCHV_COMPAT_OUTPUT` to capture into a scratch directory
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

## Validate and compare captures

The conformance harness validates the manifest structure, supported versions,
unique case IDs, safe artifact paths, artifact hashes, and JSON-normalized
payloads. It has no Rust build dependency and is useful before the Rust robot
commands exist:

```sh
tools/compat/check-conformance.sh
```

The harness compares any candidate capture that uses the same versioned
manifest format. This is the interface a future Rust shipped-binary runner and
session-protocol fixture runner should emit; neither requires new comparison
logic:

```sh
tools/compat/check-conformance.sh \
  testdata/compat/go-baseline/manifest.json \
  path/to/rust-capture/manifest.json
```

Comparison requires the same case set, format and normalization versions,
comparison tiers, normalization modes, and exit codes. Exact cases and semantic
cases without an approved profile require identical normalized artifact hashes.
Seven semantic JSON cases have narrow field-aware profiles: cycles ignore the
documented Rust cycle qualification fields, layers ignore `truncated`, rollup
ignores additive projection explanations, the self-host rollup also compares the
Go sections at the captured limit and omits the differently defined node total,
and the minimal summary omits its capture-context-dependent scaffold status.
Every other field and array item must still agree. Raw stdout and stderr remain
available beside each manifest for useful failure diagnosis. Exit status `0`
means validation/conformance passed, `1` means valid captures differ, and `2`
means a manifest or artifact is invalid.

Run the comparator regression tests with:

```sh
python3 -m unittest discover -s tools/compat -p 'test_*.py'
```

## CI verification and repeatability

CI runs `verify-go-baseline.sh` without needing access to the private sibling
repository. The verifier checks the manifest version and structure, unique case
IDs, safe fixture paths, and every captured stdout, stderr, and normalized hash:

```sh
tools/compat/verify-go-baseline.sh
```

To prove a capture is repeatable after an intentional Go change, capture twice
from the same clean Go commit into two temporary directories and compare them:

```sh
first=$(mktemp -d)
second=$(mktemp -d)
ARCHV_COMPAT_OUTPUT="$first" tools/compat/capture-go-baseline.sh
ARCHV_COMPAT_OUTPUT="$second" tools/compat/capture-go-baseline.sh
diff -ru "$first" "$second"
```

This live cross-repository capture is deliberately not part of ordinary CI:
GitHub's token for this private repository cannot read a private sibling
repository. A future integration workflow may check out both repositories with
a narrowly scoped read-only token. The committed fixture verifier remains the
required, credential-free compatibility baseline.
