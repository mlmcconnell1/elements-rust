# Release workflow

Releases are milestone evidence, not just version tags. During the split-product
migration, a release may contain only the Rust engine (R0/R1) or a compatible
pair of the Rust engine and Go viewer (R2 and later). The cumulative acceptance
criteria are defined in
[`compatibility/milestones.md`](compatibility/milestones.md).

## Versioning

Application releases use semantic versions. The Rust crates and `elements-rust`
binary normally share one release version. Session protocol and artifact schema
versions are independent `major.minor` contracts:

- bump an application version for any shipped application change;
- bump a protocol/schema minor version for backward-compatible additive changes;
- bump a protocol/schema major version when an older peer cannot safely
  interpret the new contract;
- negotiate protocol versions and capabilities at runtime rather than inferring
  compatibility from application versions;
- document every intentional incompatibility and its migration path.

Pre-1.0 releases may iterate quickly, but they do not weaken the documented
protocol, schema, fixture, or machine-output compatibility promises.

## Release preparation

1. Choose the target milestone and record the exact Rust and Go commits.
2. Confirm all included beads are closed or explicitly deferred with owners.
3. Ensure both worktrees are clean and `main` is synchronized with its remote.
4. Run the full Rust quality gates from a clean checkout:

   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --all-features -- -D warnings
   cargo test --workspace --all-features
   cargo build --workspace --all-features
   ```

5. Run the supported Go repository's full quality gates when the release changes
   fixtures, contracts, integration behavior, or the viewer.
6. Verify the committed compatibility baseline and compare the candidate capture
   at its assigned tier:

   ```bash
   tools/compat/verify-go-baseline.sh
   tools/compat/check-conformance.sh \
     testdata/compat/go-baseline/manifest.json \
     path/to/candidate/manifest.json
   ```

7. Exercise the shipped binaries, not only library tests. Confirm stdout/stderr,
   exit categories, deterministic repeated output, malformed inputs, and the
   milestone's end-to-end review workflow.
8. Review schema/protocol negotiation, supported adjacent versions, release notes,
   licenses, packaging metadata, and checksums.

Fixture refreshes follow [`development.md`](development.md): they are generated
from identified inputs, retain raw evidence, pass verification, and explain each
difference. Never refresh a golden fixture merely to make a failing test green.

## Two-binary releases

R2 and later ship `elements-rust` with a compatible Go viewer. A paired release must:

- publish an explicit engine/viewer compatibility matrix;
- install or discover both binaries on each supported platform;
- prove initialization, capability negotiation, request/response/event framing,
  cancellation, refresh, shutdown, and core-crash handling;
- reject incompatible major protocol versions clearly;
- prove that the viewer does not silently fall back to separate Go semantics;
- identify the exact artifact/schema and protocol versions in release notes.

The two applications may have different application versions. Packaging must pin
or constrain a known-compatible pair; “latest” is not a compatibility policy.

The R2 preview packages the pair as `bin/archv` and `bin/elements-rust` (with
`.exe` suffixes on Windows). The viewer discovers the engine through
`ELEMENTS_RUST_BIN`, then as a sibling of its own executable, then through `PATH`.
The compatibility manifest is maintained in the adjacent Go repository at
`release/compatibility.json`; package manifests record both application version
outputs and both source commits. Supported preview artifacts are Linux x86-64
and ARM64, macOS x86-64 and ARM64, and Windows x86-64.

## Publish and verify

Release preview, release, and publish work begins only after an explicit owner
decision. The `Paired release preview` GitHub workflow is manual-only; tags,
GitHub releases, package publication, and artifact uploads are not triggered by
pushes or pull requests.

Create release commits and tags only after required gates pass. Push product
commits and tags in each repository, publish artifacts, then install them in a
clean environment and repeat the smoke workflow. Record in the release evidence:

- repository commits and tags;
- CI run links;
- fixture manifests and conformance report;
- artifact checksums and supported platforms;
- compatibility matrix and approved deviations;
- remaining work with bead IDs.

Finally update and sync Beads in `elements-rust`, commit and push that tracking
state, and verify both `main` branches are clean and synchronized. A release is
not complete until all required commits, tags, artifacts, and Beads updates are
published successfully.
