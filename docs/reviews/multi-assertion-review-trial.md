# Multi-assertion architecture review trial

Status: discovery trial completed; bounded design reconsidered after the
HHP-Lab seven-assertion correctness case on 2026-08-01.

Trial date: 2026-08-01. CLI: locally built `elements-rust` on `main`.

## Original decision

The existing one-plan/one-assertion gate is sufficient for the exercised
system slice. The trial found ordinary JSON-authoring and repeated-review
friction, plus intentional optimistic-concurrency retries, but no atomicity,
recovery, or audit-integrity failure. No batch schema, writer, transaction
framework, or organizational quorum feature is warranted.

The safe operating pattern is to plan, review, approve, and apply each
assertion in dependency order. Preplanning several mutations is useful for
review orientation, but each later plan must be regenerated after an earlier
apply changes the authoritative source witness.

## Coherent slice and control

An isolated, newly initialized `project:demo` repository exercised the four
strict parser-validated requests in `docs/examples/elements-lifecycle/` as one
API-boundary design slice:

1. the API package is a required architectural node;
2. the API is prohibited from directly bypassing the storage boundary;
3. the API must be a descendant of the system boundary through semantic
   package levels; and
4. the API has at least one semantic member without exhaustive membership.

These assertions share planned endpoints and constrain node existence,
dependency, placement, and cardinality. Existing per-assertion `plan`,
`approve`, and `apply` operations were the control. No batch input or writer
was implemented.

The repository was initialized and scaffolded in two bootstrap commands. The
measured mutation sequence used exact per-assertion plans:

| Order | Assertion | Initial or retry plan digest | Source witness before apply | Source witness after apply | Gate elapsed |
| ---: | --- | --- | --- | --- | ---: |
| 1 | `plan:demo-api` (node) | `sha256:f5210617fd98a2bfabe469c9a6dc3855661611e861ddbf480497d2d51bf72305` | `sha256:c0b45cae21fa5b8b4c8196fc368fcc8e970783c1a67b4f0b7f2f8e83cf77b976` | `sha256:4d8235f84c40f640b93573344136b971c519dbe82beb89fd72eea08481ad57c6` | 24 ms |
| 2 | `assertion:demo-no-storage-bypass` (relationship) | `sha256:097827c336b1368fa91a792fe2ec60c1fd751b9305672f2ae6fea0948dcde6e6` | `sha256:4d8235f84c40f640b93573344136b971c519dbe82beb89fd72eea08481ad57c6` | `sha256:851203136d26ef25abd557a97d4ac9196a656afece12862c94efc8d3d5664b14` | 25 ms |
| 3 | `assertion:demo-api-placement` (placement) | initial `sha256:a4d0e81cbdc49c904f13076273deb2968d70b9bb623d1a6d51b88676ad90941c`; retry `sha256:5daa62c225c4b8ed00d3be96eb6c4265baa815811936525fab05b67c52659a98` | `sha256:851203136d26ef25abd557a97d4ac9196a656afece12862c94efc8d3d5664b14` | `sha256:8e9f6251d4e8ab1408b2191ad1f3779a11f2944b5f05530354f4e8643b3c3f70` | 41 ms including replan |
| 4 | `assertion:demo-api-members` (cardinality) | initial `sha256:e565937b6e27c4d8ad8aba3c2663ab18897e176f30383acc0215097719c5a2c3`; retry `sha256:5295c551f1747553f0a3890f3fb02a715d991c80074bb82566384157e16466b3` | `sha256:8e9f6251d4e8ab1408b2191ad1f3779a11f2944b5f05530354f4e8643b3c3f70` | `sha256:9c30d6c772eb1c06eddfccb54286b72a1b337ba336f65f4cbef1a53df77bf40a` | 50 ms including replan |

The measured gate time is local `plan` plus `approve` plus `apply`, excluding
human reading time. The final canonical stream contained exactly four records
in the table's order and had file SHA-256
`2936e3b8ca890447c911192fabf86e225aa7e1473c0c490edc76b5cb2921be2e`.

## Retries, partial state, and audit behavior

Relationship, placement, and cardinality were initially planned together
against source witness
`sha256:4d8235f84c40f640b93573344136b971c519dbe82beb89fd72eea08481ad57c6`.
Applying the relationship advanced the witness. Approval and application of
the initial placement plan then both returned recoverable `stale_state`, with
the expected and actual witnesses in the typed error. The initial cardinality
approval did the same after placement advanced the source again. Replanning
each assertion produced a new digest bound to the current witness; review and
application then succeeded.

An exact second application attempt for the already consumed node plan was
rejected with non-recoverable `conflict` instead of duplicating the record.
The decision ledger and application receipts retained the plan digest,
decision witness, actor, timestamps, source witnesses before and after,
assertion and revision identities, revision content witness, and receipt
witness. Recovery required no rollback, manual stream edit, or ambiguous
partial receipt.

There were temporarily partial repository states containing one, then two,
then three of the four proposed assertions. This was accepted by the command
workflow but was not temporarily inconsistent accepted architecture: every
record remained `lifecycle:"proposed"` and therefore non-normative. Each
individual assertion was valid at append time, shared endpoint references did
not invent endpoint acceptance, and the final order was deterministic. A
reviewer who requires all four decisions to become normative together can
withhold their separate acceptance transitions until all proposals are
present and reviewed; this trial found no correctness requirement for atomic
proposal application.

## Operator cost and threshold assessment

The normal sequential path is two bootstrap commands plus three gate commands
per assertion: 14 commands for this four-assertion slice. The deliberate
preplanning experiment added two stale approvals, two replans, one stale apply
attempt, and one duplicate-apply probe. Those were measurement steps, not
required workflow. The actual plans were small, exact, independently
reviewable JSON documents; the only material repetition was entering actor,
reason, and timestamp arguments.

| Batch threshold | Trial result |
| --- | --- |
| Atomicity failure | None; intermediate proposals were non-normative and valid |
| Unacceptable stale-CAS churn | None; two intentionally stale plans failed before mutation and replanned in tens of milliseconds |
| Recovery failure | None; no rollback or repair was needed |
| Audit ambiguity | None; per-assertion decisions and receipts retained exact identities and witnesses |
| Mere authoring inconvenience | Present; repeated JSON attribution and three gate commands per assertion |

Documentation, templates, and a simple caller-side loop are sufficient for
the observed inconvenience. A future batch feature should be reconsidered
only after a real trial demonstrates one of the correctness failures above.
If that threshold is crossed, the bounded design must limit batch size, use
one source witness/digest, impose deterministic assertion order, provide
all-or-nothing apply and recovery, and retain every per-assertion identity. It
must not grow into an organizational quorum system or generalized transaction
framework.

## HHP-Lab reconsideration and bounded decision

HHP-Lab subsequently selected seven already-proposed assertion revisions for
one human acceptance decision. Seven independent acceptance plans could not
represent that decision: all were bound to the same canonical stream witness,
and applying the first necessarily made the other six approved plans stale.
Sequential regeneration would create six newly reviewed digests and expose
partially normative architecture. This is an atomicity and audit-integrity
requirement, not authoring inconvenience, so it crosses the threshold above.

Elements therefore supports a deliberately narrow atomic acceptance batch:
`batch-plan`, `batch-approve`, and `batch-apply`. A batch contains 1 through 32
exact current proposed revisions. Items are sorted by stable assertion ID; one
digest covers the source-stream witness, every prior revision/content witness,
every generated accepted revision, complete warnings, and canonical append
bytes. One decision accepts, rejects, or defers the complete digest. Apply
revalidates the stream and every item under the repository mutation locks,
validates the complete prospective history, and replaces the stream once. It
never applies a subset. The receipt retains every item and both stream
witnesses, and an exact retry or post-commit receipt recovery cannot duplicate
revisions.

This does not introduce cross-file transactions, organizational authority,
quorums, delegation, or general execution. Use the existing single-assertion
gate unless multiple proposed revisions genuinely form one acceptance fact.
