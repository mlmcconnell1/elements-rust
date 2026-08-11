<!-- elr-agent-instructions-v1 -->

---

## Elements Workflow Integration

`elr` is the installed command alias for `elements-rust`; both names invoke the same architecture engine. Examples below use `elements-rust` for portability.
Goals owns desired functionality, Elements owns reviewed architecture and structural facts, and Beads owns realization work.
Use `rg` or repository-native search to select an exact ID, path, or symbol before asking Elements for structure or impact:

```bash
elements-rust node <ID_OR_PATH>
elements-rust impact
elements-rust scaffold --repo .
```

Task-prose interpretation and cross-provider orientation belong to the agent or Rosetta; Elements answers deterministic structural questions about explicit anchors.
Rosetta reads Goals, Elements, and Beads without becoming their authority.
Treat `.elements/elements.scaffold.jsonl` as generated facts and `.elements/elements.registry.jsonl` as persistent identity; never hand-edit either file.

Every ordinary reconciliation response also includes an advisory intent/scaffold coverage itch summary. Reconciliation may be technically current while accepted intent, scaffold structure, or both need attention; investigate and eventually resolve the reported next action. The initial diagnostic is advisory, not a failure or hard gate. `indeterminate` means the evidence is insufficient to claim coverage, not that coverage is complete.

<!-- end-elr-agent-instructions -->
