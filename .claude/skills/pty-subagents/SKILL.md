---
name: pty-subagents
description: Launch, supervise, recover, and integrate interactive CLI coding agents through PTYs. Use Roundtrip for one worker correction pass followed by orchestrator review and fixes.
---

# Driving pty-subagents

Use [Pulse](references/pty-subagents.md#pulse) automatically when supervising
workers. Run `scripts/watch-any.sh --status` for a snapshot and omit
`--status` to wait for attention. Inspect the actual prompt before answering
and verify the work after each turn. Keep the quiet-log fallback for workers
without reliable events.

Say **Roundtrip** on an active PTY assignment or include it in a new request
such as “Use PTY workers to fix the parser. Roundtrip.” The orchestrator
reviews the work, sends findings back once, reviews the revisions, then
personally fixes and verifies what remains. Follow the
[Roundtrip procedure](references/pty-subagents.md#roundtrip) when requested.

For the complete architecture, operating procedure, approval policy, recovery
guidance, and pitfalls, read
[references/pty-subagents.md](references/pty-subagents.md).

For supervised ACP agents with a native stdio protocol, read
[references/acp-subagents.md](references/acp-subagents.md). The ACP helper is
experimental and complements the PTY workflow; it does not replace terminal
supervision for agents whose ACP tool flow is not yet verified.

For **Luna High** (Codex with `gpt-6-luna` and high reasoning through the
operator's existing ChatGPT login), another Codex model, or **Mercury High**
(Mercury 3 with high reasoning through the local credential proxy), see
[Selecting a model and reasoning effort](references/pty-subagents.md#selecting-a-model-and-reasoning-effort).

The PTY workflow uses ordinary shell tools and the packaged helpers. A
non-Codex supervisor can run it under the same OS account as the operator;
Codex CLI then inherits that account's existing login and user configuration.
No Codex-native delegation interface is required.

Reusable helpers are under `scripts/`. Resolve their paths relative to this
skill directory; do not assume the skill was installed at a fixed absolute path.

Before launching the workflow, check its runtime prerequisites. In particular,
the screen renderer requires Python and `pyte`; agentenv copies skill files but
does not install runtime dependencies. Install `pyte` in a per-user virtual
environment such as `~/.local/share/pty-subagents/venv` and run
`scripts/render.py` with that environment's `bin/python`. Keep model wrappers
such as `codex-luna-high` in a per-user directory on `PATH`, such as
`~/.local/bin`. Never put either in the supervised repository. The helper
scripts report actionable errors when a prerequisite is missing.
