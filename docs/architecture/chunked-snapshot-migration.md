# Chunked snapshot migration

The `elements-app::chunked_snapshot_migration` service is the compatibility
boundary for moving existing JSONL authorities into manifest-selected storage.
Migration is staged:

1. `plan` parses and validates the source without creating a store, selecting a
   manifest, or changing a legacy artifact.
2. `apply` compares the current source bytes with the plan's exact source
   witness, stages immutable chunks, and publishes through the existing
   manifest compare-and-swap.
3. Apply appends `migration/evidence.jsonl` only after publication. Repeating
   the same migration ID with identical evidence is idempotent; a different
   result for that ID is a conflict.

The CLI equivalents are:

```text
elr snapshot capabilities
elr snapshot bulk-upload --source PATH --upload-id ID --artifact-id ID --scope-id ID --manifest-id ID
elr snapshot migrate --source PATH --format v8-intent --project-id ID
elr snapshot migrate --source PATH --format v8-intent --project-id ID --apply
elr snapshot migrate --bulk-handle HANDLE.json --format v8-intent --project-id ID
elr snapshot migrate --bulk-handle HANDLE.json --format v8-intent --project-id ID --apply
elr snapshot export --format v8-intent
```

The session route `snapshot.migrate.bulk` accepts the same path-free handle,
format, project, revision, and apply fields. It resolves the artifact store
under the repository opened by `session/open`, so source bytes do not cross a
session frame.

For sources larger than the CLI/session inline bound, a finalized bulk artifact
handle is the bounded ingress. `plan_bulk` and `apply_bulk` open the handle only
through the repository-authorized `BulkArtifactStore`, validate its immutable
manifest, and hash/parse the artifact through a fixed-size reader. The handle
JSON is small request metadata; the source bytes remain in the artifact store
and are never embedded in the migration request or session frame. Applying a
bulk plan rehashes the exact handle before publication, preserving stale-source
detection and the same manifest CAS/evidence guarantees as inline migration.
`snapshot bulk-upload` is the explicit CLI producer for these handles: it
streams a regular source file through the upload chunker, applies the supplied
artifact/chunk/line quotas, and emits only the small handle metadata. A failed
upload leaves an inspectable staged upload; no cleanup or selection is implicit.

Bulk apply performs one bounded validation pass into a disk-backed staging
table, then reads those normalized rows in order while installing immutable
content chunks one at a time. The migration plan retains only source metadata;
the staged rows and current publication chunk are bounded working sets, while
the manifest retains only chunk references. Bulk evidence hashes the canonical
export through a bounded writer as well. Inline migration keeps its existing
in-memory compatibility path and remains capped by the CLI/session operation
input limit.

Supported sources are legacy intent JSONL (supported `elements.intent` schema
versions), v8 intent-element JSONL, scaffold JSONL, and semantic observation
JSONL. Legacy planned Elements are projected to v8 intent elements while the
complete original record is retained under the explicit
`x-elements/legacy-intent` extension. Legacy records such as planned
relationships that have no lossless v8 element representation are rejected
with the `unsupported` error kind; they are never silently dropped.

Exports are deterministic newline-delimited JSON. Intent exports contain v8
intent elements. Structural exports select either the scaffold or observation
stream from the same structural snapshot, preserving the authority boundary.
The evidence record binds source bytes, source schema versions, target
manifest/snapshot/root witnesses, and export bytes. Unsupported schema
versions are rejected before any chunk or selection write.
