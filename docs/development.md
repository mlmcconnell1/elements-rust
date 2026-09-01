# Local development workflow

This repository contains the authoritative Rust engine. The sibling
`../elements-viewer` repository contains the Go viewer. Work is tracked in this
repository's Beads database. Keep semantic behavior in Rust and presentation
behavior in Go.

## Setup

Install [rustup](https://rustup.rs/) and clone both repositories as siblings:

```text
Source/
  elements-rust/
  elements-viewer/
```

Rust commands automatically use the toolchain pinned in
[`rust-toolchain.toml`](../rust-toolchain.toml), including `rustfmt` and Clippy.
Do not advance the pin as an incidental part of another change. A toolchain
update is a reviewed compatibility change and must pass all gates below.

### Cargo artifacts in linked worktrees

Install `sccache` and ensure it is available on `PATH`, then enable the tracked
Git hooks once per clone:

```bash
git config core.hooksPath .githooks
```

After `git worktree add`, the `post-checkout` hook creates an ignored
`.cargo/config.toml` in the new linked worktree. It gives each worktree a
separate target directory under `/data/cargo-targets/elements-rust/` and uses
`sccache` as Cargo's Rust compiler wrapper. For example, a worktree named
`elements-rust-agent-cache-index-parity` receives:

```toml
[build]
target-dir = "/data/cargo-targets/elements-rust/cache-index-parity"
rustc-wrapper = "sccache"
```

The hook does not change the primary checkout and never overwrites an existing
worktree `.cargo/config.toml`. Because `.cargo/` is ignored, these absolute,
machine-local paths are not committed. Existing linked worktrees must be
configured separately or recreated after the hook is enabled.

## Starting work

The issue database lives in this repository's `.beads` directory:

```bash
cd ../elements-rust
bv --robot-triage
br show <issue>
br update <issue> --status=in_progress
```

Use `bv` only with `--robot-*` flags. Record which repository each bead changes.
For a cross-repository bead, keep commits independently buildable and link both
commit IDs in the bead or handoff.

Before editing, inspect `git status` in both repositories and preserve unrelated
work. Work on `main`; never delete files or run destructive cleanup commands
without the explicit authorization required by each repository's `AGENTS.md`.

## Development loop

Run focused tests while editing, then run the full Rust gates for substantive
changes:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo build --workspace --all-features
```

GitHub Actions does not repeat these gates automatically on pushes or pull
requests. The `CI` workflow is manual-only and is run with `workflow_dispatch`
when the owner wants remote-run evidence. Local quality gates remain required
before landing changes.

Machine interfaces write only their declared JSON, JSONL, or framed protocol to
stdout. Logs and human diagnostics belong on stderr. Changes to schemas,
identity, robot output, artifacts, extraction, or the Go/Rust session boundary
also require compatibility evidence.

## Compatibility and fixture changes

The committed Go baseline is verified without access to the sibling repository:

```bash
tools/compat/verify-go-baseline.sh
tools/compat/check-conformance.sh
```

To capture current Go behavior, first ensure the Go checkout has no tracked
changes, then run:

```bash
tools/compat/capture-go-baseline.sh
```

The capture script builds the Go reference from its recorded commit. Do not use
an installed `archv` as the reference. See
[`tools/compat/README.md`](../tools/compat/README.md) for scratch captures,
repeatability checks, and Rust candidate comparison.

Refresh committed fixtures only when observable behavior intentionally changes
or a new conformance case is added. In the same change:

1. Update the compatibility tier or decision when necessary.
2. Capture from an identified, clean Go commit or generate through the documented
   authoritative producer.
3. Retain raw output and normalization metadata; never hand-edit captured output.
4. Run the verifier and conformance comparison.
5. Explain every difference. Record approved intentional deviations before
   accepting them.
6. Update consumers and tests in both repositories when the boundary changes.

Canonical schema and protocol fixtures must remain language-neutral. Go and Rust
types conform to those fixtures; neither language gets an independently evolved
copy of the contract.

## Landing a bead

Run the relevant full gates in every changed repository. Commit and push product
changes in `elements-rust` first, then commit and push `elements-viewer`:

```bash
git status
git add <changed-files>
git commit -m "<description>"
git pull --rebase
git push
```

Then close or update the issue in `elements-rust`, export Beads, commit any
tracking changes, and push:

```bash
br close <issue> --reason="Completed"
br sync --flush-only
git status
git add .beads/
git commit -m "sync beads"
git pull --rebase
git push
```

Omit an empty Beads commit. Finish by verifying that each changed repository is
clean and its `main` branch is synchronized with `origin/main`. File beads for
known follow-up work rather than leaving it only in a commit message.
