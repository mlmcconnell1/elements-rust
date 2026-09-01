# Persistent structural index and cache

Status: reviewed design for `elements-rust-persistent-structural-index-cache-oemk.1`.
The design is additive: it does not change a command, the current JSONL
formats, or the authority of any existing artifact. The machine-readable table
and bound inventory is in [`persistent-structural-index-cache.schema.json`](persistent-structural-index-cache.schema.json).

## Boundary and ownership

The database is a disposable, derived read model. It is never an authority and
must never be used to reconstruct authored intent, identity history, or change
history without validating the canonical inputs first.

| Concern | Authority/input | Cache treatment |
| --- | --- | --- |
| Project identity and authored architecture | `.elements/elements.project.json`, `.elements/elements.v6.jsonl`, native working-intent and planned-correspondence stores | Read and witness; never write |
| Persistent element identity and rename aliases | `.elements/elements.registry.jsonl` | Read and witness; registry remains canonical |
| Current observed structure | `.elements/elements.scaffold.jsonl`, `.elements/elements.observations.jsonl` | Parse, index, and re-export deterministically |
| Append-only provenance and evidence | `.elements/elements.changes.jsonl` and retained checkpoint/history artifacts | Out of scope for the cache |
| Indexed structural queries | None | Derived rows only |

The cache is `.elements/elements.structural.sqlite3`. SQLite may create
`elements.structural.sqlite3-wal` and `elements.structural.sqlite3-shm` beside
it; these files are one cache and must be copied or quarantined together. The
cache is not a required interchange artifact and should be ignored by a future
project-level generated-artifact policy. The source walker must continue to
exclude the `.elements` directory, so the cache cannot become an input to its
own scaffold.

The implementation in the next beads must add the cache to the storage-role
manifest as a derived, non-canonical artifact. This design deliberately does
not alter that manifest or route production queries.

## Identity, selection, and invalidation

There are three distinct witnesses:

* `source_content_witness` is the domain-separated SHA-256 witness over the
  sorted repository-relative source inputs and their bytes.
* `snapshot_id` is a stable ID for the complete indexed view. It is derived
  from the project ID, source witness, registry witness, extractor/config
  witnesses, and all relevant schema versions; timestamps and absolute paths
  are excluded.
* `content_witness` binds the complete canonical authority witness set used to
  produce the selected snapshot. Indexed rows remain independently witnessed;
  refresh does not serialize unchanged rows merely to recompute this aggregate.

The source snapshot must include the selected relative path, file content
witness, language, extractor version, extractor/config witness, and applicable
package/build-boundary witness. The identity registry witness and the exact
scaffold/observation schema versions are inputs too. A cache hit is therefore
an exact-key hit, not a heuristic based on mtime or file size.

The implementation's ExtractionKey uses the domain-separated extraction-key digest.
Its ordered material is
the project ID, registry-content witness, extractor-registry witness,
extractor-configuration witness (including source-walk policy), scaffold and
observation schema versions, normalized repository-relative path, persistent
identity when present, language, file-content witness, build/test context,
extractor version, file configuration witness, and package-boundary witness.
The aggregate source-set witness is intentionally excluded so an unrelated
file change does not evict this file's result. lookup_extraction accepts only
an exact key and validates the stored JSON, byte count, and facts witness before
returning it; malformed or tampered rows are corruption rather than cache
misses.

The current selection is one row in `selected_snapshot`; all query reads begin
with that row and carry its `(snapshot_id, content_witness)`. A refresh stages a
new snapshot under a new ID and changes selection only in the same commit after
all rows and witnesses validate. A continuation token must contain the
operation ID, normalized request digest, snapshot ID, and content witness;
tokens from another operation, request, or snapshot are stale-state errors.

Per-file extraction reuse is conservative:

* A content, normalized-path/identity, language, extractor-version,
  configuration, package/build-boundary, project, or registry-input change is a
  miss for that file.
* A deletion removes the file's snapshot mapping and triggers relationship
  re-resolution. A rename may reuse the registry identity, but it still
  re-extracts under the new path unless the complete extraction key matches.
* A workspace/package manifest, source-walk policy, extractor registry, schema,
  or project identity change is a documented global invalidator. If dependency
  context cannot be localized, invalidate the affected package (or the whole
  snapshot when the package boundary is uncertain).
* A changed file can invalidate relationships outside that file; final
  relationship resolution is deterministic over the complete staged set.

ExtractionKey::invalidation_against exposes this policy to the incremental
refresh bead: content, path/identity, language, extractor-version, or
file-configuration changes are file-scoped; build/test context or package
boundary changes are package-scoped; project, registry, extractor registry,
global configuration, source-walk policy, and schema changes are
snapshot-scoped. When dependency context cannot be localized, callers must
choose the broader package or snapshot scope rather than reuse a partial
result.

## SQLite choice and connection policy

Use `rusqlite` with its `bundled` feature in the implementation bead, pinned in
`Cargo.lock` after checking the workspace MSRV. The current upstream release
line is `rusqlite` 0.40.x and its bundled feature supplies SQLite 3.53.x. This
avoids an unreviewed system SQLite version and provides the SQLite API needed
here without introducing an async runtime, ORM, or a second query model. Do
not add `sqlx`, Diesel, sled, or a server database for this local derived
store. The implementation must assert at startup/test time that the bundled
SQLite is at least 3.51.3, the first release containing the March 2026 WAL
reset fix.

SQLite's official documentation supports this choice: WAL permits readers and
the single writer to proceed concurrently, while all connections must be on
the same host and only one writer exists ([WAL overview](https://www.sqlite.org/wal.html));
read transactions observe one stable end mark ([WAL concurrency](https://www.sqlite.org/wal.html#concurrency));
and explicit transaction modes define when a write lock is acquired
([transactions](https://www.sqlite.org/lang_transaction.html)). The cache is
therefore local-worktree only, with a bounded busy timeout and one writer
transaction at a time. The SQLite documentation also records the WAL-reset
corruption fix in 3.51.3 and later ([WAL-reset bug](https://www.sqlite.org/wal.html#the_wal_reset_bug)).

On open, execute and verify:

```sql
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA busy_timeout = 5000;
PRAGMA application_id = 0x454C5253; -- "ELRS"
```

If WAL cannot be enabled (for example, a network filesystem), return a typed
`cache_unavailable` result and use the existing JSONL path; never silently
serve a partial index. Checkpoint at refresh completion and before a deliberate
cache copy. Keep `-wal` and `-shm` with the database. A long-lived reader must
be bounded so it cannot starve checkpoints indefinitely.

## Schema and indexes

The schema version is `elements.structural_cache/5.0`; `PRAGMA user_version`
and `cache_meta.schema_version` must agree. The complete column/index inventory
is machine-readable in the companion schema file. The tables have these roles:

* `cache_meta` stores schema/application IDs, producer and SQLite versions,
  project ID, extractor/config witnesses, canonical input witnesses, bounds,
  and the selected snapshot ID. Values are typed by `value_kind`; unknown or
  missing required keys make the cache incompatible.
* `snapshots` stores one content-addressed candidate per refresh, including
  source, registry, scaffold, observation, extractor, and row/content
  witnesses. Its metadata-only scaffold file signature may be refreshed when
  identical authority content is observed at a new physical file identity; it
  is excluded from snapshot identity. A candidate is not visible until
  selected; delta candidates point at a parent snapshot and are periodically
  compacted.
* `selected_snapshot` contains exactly one row and is the atomic manifest
  selection. It references `snapshots(snapshot_id)`.
* `source_inputs` records every walked input and its content/context witnesses,
  normalized path, language, package boundary, and the reusable extraction key.
* `extraction_cache` stores typed per-file extraction facts as canonical JSON
  bytes plus their witness. It is keyed by the complete extraction key and is
  safe to discard and regenerate.
* `elements` stores the indexed observed element projection, including the
  original record bytes, source witness, locator, path, kind, and optional
  parent identity.
* `relationships` stores the original relationship record and its endpoints,
  type, ordinal, resolution flags, and witness. Endpoint IDs intentionally do
  not have foreign keys: the current model retains dangling relationships for
  diagnostics even though the graph projection omits them.
* `locators` and `paths` provide separate exact lookup indexes, allowing a
  future query to avoid loading element rows that do not match.
* `adjacency` stores forward and reverse edges with a stable ordinal only for
  relationships whose two endpoints resolve in the same snapshot. It is
  deliberately explicit even though it can be derived from relationships so
  frontier queries do not materialize the complete graph.
* `global_projections` stores complete, witness-bound JSON projections for
  summary counts and rollups, SCC/cycle identities, effective layer groups,
  and impact hotspot/cycle decorations. These rows are rebuilt transactionally
  with every selected snapshot; readers validate their witness before decode.

Every snapshot-scoped primary key begins with `snapshot_id`. Foreign keys use
`ON DELETE CASCADE` only inside the disposable cache. Canonical JSON is stored
for lossless diagnostics/rebuild parity, but indexed columns are the only query
surface; JSON expressions are not part of the contract.

Representative plans (the implementation must assert the relevant index is
used with `EXPLAIN QUERY PLAN`):

```sql
-- exact node: PRIMARY KEY (snapshot_id, element_id)
SELECT record_json FROM elements
 WHERE snapshot_id = ?1 AND element_id = ?2;

-- hierarchy page: idx_elements_parent_name covers the bounded order
SELECT element_id, name, kind FROM elements
 WHERE snapshot_id = ?1 AND parent_id = ?2
 ORDER BY name, element_id LIMIT ?3;

-- forward impact frontier: idx_adjacency_forward covers the walk
SELECT target_id, relationship_id, ordinal FROM adjacency
 WHERE snapshot_id = ?1 AND direction = 'forward' AND source_id = ?2
 ORDER BY ordinal, target_id LIMIT ?3;

-- locator lookup: UNIQUE (snapshot_id, locator, locator_kind)
SELECT element_id FROM locators
 WHERE snapshot_id = ?1 AND locator = ?2 AND locator_kind = ?3;
```

The corresponding plan assertions are intentionally shape-based (SQLite may
vary wording between releases): exact node and locator lookups must report a
`SEARCH` using their composite primary-key auto-index; hierarchy must report a
`SEARCH` using `idx_elements_parent_name`; the frontier query must report a
`SEARCH` using `idx_adjacency_forward`; and no plan may report a full scan of
the complete `elements` or `relationships` table for these bounded requests.
The storage tests should run the same statements through `EXPLAIN QUERY PLAN`
and fail if the named index disappears.

The query layer must page by explicit limits and byte budgets. It must not
clone a complete `ArchitectureModel` or graph for an indexed request. Global
counts are allowed to scan indexed rows within a read transaction and must
report truncation when a configured budget is reached.

## Refresh, rebuild, export, and recovery

Canonical artifact writes and cache publication are separate durability
boundaries. The refresh order is:

1. Read and validate the canonical project, registry, scaffold, and observation
   JSONL. Invalid canonical input is an error; it never gets replaced by cache
   content.
2. Compute all input witnesses and the candidate `snapshot_id`.
3. Open a write connection and `BEGIN IMMEDIATE`. Stage source inputs,
   reusable extraction rows, elements, relationships, locators, paths, and
   adjacency for the candidate ID. Validate endpoint identities, counts,
   deterministic ordering, endpoint resolution flags, and the candidate
   content witness. Preserve dangling relationship rows; do not add them to
   adjacency.
4. Upsert `cache_meta`, replace the single `selected_snapshot` row, commit, and
   checkpoint. Until commit, readers continue to see the previous selected
   snapshot.

The cache never writes the canonical JSONL. Deterministic rebuild reads the
canonical streams in their documented order, sorts each indexed collection by
the stable keys in the schema, and emits the same row witnesses every time.
A diagnostic JSONL export is explicitly non-authoritative and includes the
selected snapshot witnesses; importing it requires revalidation against the
canonical input witnesses.

The scaffold refresh integration follows the same boundary. It computes an
exact key for each selected source file, reuses only validated extraction facts
whose path and language still match, and records hit, miss, and corruption
counts. Canonical scaffold and observation JSONL are written before the cache
refresh is published; the persistent identity registry is also completed
before cache publication. A failed cache transaction therefore leaves the
previous selected snapshot available, while a failed canonical write never
selects a partial cache snapshot.

Recovery is typed and lossless with respect to authority:

* Missing cache: create a new database and rebuild.
* Schema 4 cache: transactionally add the schema 5 global-projection table and
  advance both version markers in place. Existing snapshot rows remain usable;
  the next refresh detects missing named projections and regenerates all six
  before treating an unchanged snapshot as complete.
* Schema/application/SQLite incompatibility: report `cache_incompatible` and
  stage a new database; preserve the old file for explicit quarantine/cleanup.
* Malformed metadata, selected-manifest disagreement, or a served row's logical
  witness mismatch: report `cache_corrupt`, retain the bytes for diagnostics,
  and rebuild from canonical JSONL. Whole-database `PRAGMA integrity_check` is
  an explicit doctor/recovery operation, not per-query startup work; ordinary
  reads rely on SQLite page checks plus bounded logical validation of every
  projection they serve.
* Interrupted staging or process crash: SQLite rolls back the uncommitted
  candidate; select the last complete snapshot after integrity and witness
  checks. If none remains, rebuild.
* Disk-full, lock timeout, or checkpoint failure: leave the previous selection
  untouched, return a typed cache error, and continue to offer the existing
  JSONL/fallback path.

No recovery path deletes or mutates an authoritative artifact. Cache cleanup is
an explicit later operation, not an implicit side effect of opening or reading.

Delta snapshots inherit unchanged rows through `snapshot_lineage` and mask
removed rows with `snapshot_tombstones`. A selected lineage is bounded to 32
delta levels. When the bound is reached, the next successful refresh writes a
flat snapshot, selects it atomically, and removes only snapshots no longer
reachable from that selection. A failed refresh therefore leaves both the
previous selection and its rollback lineage intact.

Relationship ordinals are a complete-snapshot ordering projection. The cache
stores a witness of the relationship identity set and treats any identity-set
change as a global relationship invalidator; content-only changes with stable
relationship identities remain eligible for file-scoped deltas.

## Resource bounds and observability

Primary one-shot cache-first routing is available for projections whose
complete canonical answer is represented by bounded index reads:
unannotated search, node neighborhoods, anchored graphs, and the persisted
global summary/cycle/layer/impact projections. Requests requiring annotation
overlays, filters not represented by a stored projection, or unsupported
packaging context retain the canonical path. An incomplete indexed
approximation must return `None` and fall back; it must never fill canonical
fields with zero or empty placeholders.

Cache selection uses a metadata-v2 scaffold marker. On Unix this includes
size, nanosecond mtime and ctime, device, and inode, so ordinary rewrites and
same-size replacements cannot reuse stale rows without reading the complete
scaffold. Platforms without an equally strong bounded marker conservatively
use the canonical path. Indexed one-shot responses retain the recorded source
witness but report source freshness as unknown/uninspected; an exact current
source witness requires the explicit canonical repository walk used by
currentness-sensitive commands, including summary and impact when eligible for
a global cache-first projection. That walk is an explicit freshness cost; it
does not parse the scaffold or construct an architecture model. An
authority-identical refresh repairs a
changed metadata marker (for example, after an atomic byte-identical scaffold
replacement) without rebuilding or restaging snapshot rows.

Initial defaults are intentionally explicit and configurable: 4 GiB maximum
cache file size, 8 MiB maximum serialized extraction-facts value, 10 million
elements and 20 million relationships per snapshot, 256 rows and 1 MiB per
query page, 100,000 frontier entries per graph request, and a 64 MiB SQLite
page-cache target. An indexed projection exceeding its internal frontier bound
falls back to the canonical implementation; user-request bounds retain the
existing typed limit/truncation shape. Neither path allocates an unbounded
result. The test suite must exercise these limits with synthetic data rather
than commit a huge fixture.

Record cache hit/miss counts by invalidation reason, rows staged, affected
source paths/elements, lineage depth, compaction, bytes read, refresh duration,
selected snapshot witness, WAL/checkpoint outcome, and fallback reason. A
file-scoped refresh compares source manifests and queries only affected element,
relationship, locator, path, and adjacency keys; global/package invalidators
intentionally use the complete projection. Timings are diagnostics, not identity. Scale evidence must
report cold rebuild, warm open, unchanged refresh, one-file delta, package
invalidation, corruption recovery, and peak memory without making
machine-independent timing claims.

### Regression and scale evidence

The deterministic regression corpus lives in
`crates/elements-app/tests/structural_cache_regression.rs`; it is generated at
test time and is not committed as a large fixture. The default scale is 2,001
elements (including one synthetic root), 8,000 relationships, and 2,000
source-input rows. Run the complete cache matrix with:

```bash
cargo test -p elements-app --test structural_cache_regression -- --nocapture
```

The suite verifies cold rebuild of a missing cache, bounded warm reopen, a
zero-staging unchanged refresh, a single-file delta with deterministic work
counters, package-wide boundary invalidation, typed
corruption recovery with quarantine, failed-candidate rollback, bounded page
conservation, and parity between paged indexed records and the legacy
`ArchitectureModel` record set. It emits one
`elements.structural-cache-regression/1.0` JSON diagnostic containing the
operation timings, cache bytes before and after the delta, query timings, page
size, and Linux `VmHWM` when available. The byte and memory observations include
SQLite sidecars where present.

The committed corpus also enforces a 128 MiB cache ceiling, a 1 GiB whole-test
peak-RSS ceiling when Linux exposes `VmHWM`, zero work for an exact unchanged
refresh, and warm-open/unchanged ratios relative to the same-run cold rebuild.
Absolute timings remain reproducible observations rather than portable
pass/fail claims. For release evidence, record the host, OS, Rust/SQLite versions,
corpus sizes, exact command, and emitted JSON. A useful starting guard on the
recorded four-core Linux development host is 10 seconds for cold rebuild, 10
seconds for unchanged or delta refresh, 2 seconds for warm open, 2 seconds for
the bounded search, 256-row maximum pages, and 256 MiB for the complete cache
file plus `-wal`/`-shm`; adjust only with new host-qualified evidence. Peak RSS
is reported for the test process when Linux exposes `VmHWM`; the session
benchmark remains the release guard for sidecar startup and long-lived request
RSS.

## Explicit non-goals for this bead

This design does not add a dependency, create the database, change the storage
manifest, route any command, implement incremental extraction, or define new
wire response fields. Do not route production queries from this bead. Those are
separate beads and must consume this contract without weakening the authority,
witness, ordering, or recovery rules above.
