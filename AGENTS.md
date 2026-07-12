# AGENTS.md - arch-rust

Guidelines for coding agents working in this Rust architecture engine.

## Repository boundary

`arch-rust` owns architecture semantics, deterministic extraction, graph and
policy analysis, agent/headless commands, and the typed session used by the Go
viewer. The sibling `arch-viewer` repository owns terminal interaction and
rendering. Do not duplicate semantic decisions in Go.

Implementation work is currently tracked with `br` in
`../arch-viewer/.beads`. Update the relevant bead before and after work in this
repository, and sync that repository's Beads data when landing changes.

## Branch and destructive operations

- Work only on `main`; never reference a legacy default branch.
- Never delete files or directories without explicit written user permission.
- Never run destructive Git or filesystem commands such as `git reset --hard`,
  `git clean -fd`, or recursive removal.
- Preserve unrelated and untracked user work in both repositories.

## Rust quality gates

Once the workspace exists, substantive changes must pass:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo build --workspace --all-features
```

Run cross-repository compatibility checks when changing schemas, robot output,
or the Go/Rust session boundary. Machine output belongs on stdout; diagnostics
and logs belong on stderr.

## Landing work

Keep both repositories synchronized when a bead affects both. Commit and push
`arch-rust`, then update/close and sync the bead in `arch-viewer`, commit that
tracking change, and push it. Report any remaining follow-up work.
