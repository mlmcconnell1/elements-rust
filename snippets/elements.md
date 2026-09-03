<!-- elements-agent-instructions-v1 -->

## Elements

Elements (`elements-rust`, also installed as `elr`) is the repository's
architecture engine. It deterministically extracts observed code structure,
maintains stable Element identities, models working architecture intent,
reconciles intent with implementation, analyzes structural impact and drift,
and records reviewed architecture decisions and exact change provenance.

Elements answers structural questions about explicit IDs, paths, or symbols; it
does not interpret task prose or decide what work to schedule. Use `rg` or
repository-native search to choose an anchor first. Goals, when present, owns
desired outcomes and evidence; Beads owns work tracking; Elements owns
architecture and structural facts.

```bash
# Discover the installed command and its machine-readable contracts.
elr --help
elr capabilities
elr <COMMAND> --help

# Initialize once, then generate or verify deterministic repository facts.
elr init --project-id <PROJECT_ID>
elr scaffold --repo .
elr scaffold --repo . --check

# Inspect structure and changed-code impact.
elr summary
elr node <ID_OR_REPO_RELATIVE_PATH>
elr search <LITERAL>
elr graph <ID_OR_REPO_RELATIVE_PATH>
elr impact                         # unstaged and staged changes
elr impact --staged
elr current --repo .               # current source, without refreshing files
elr cycles
elr layers

# Inspect working intent and reconciliation; discover governed review flows.
elr intent view --working-intent --repo .
elr reconcile --working-intent --repo . --input <STATE_JSON>
elr review-packet --help
```

Commands emit bounded, schema-versioned JSON by default; supported structural
reads also offer `--format toon` and opaque continuation tokens. Treat
`.elements/elements.scaffold.jsonl` and
`.elements/elements.observations.jsonl` as generated observations, and
`.elements/elements.registry.jsonl` as persistent identity. Never hand-edit
them. Read and preview operations do not grant approval for architecture
changes; use the explicit review/decision/apply workflow advertised by the
relevant command.

<!-- end-elements-agent-instructions -->
