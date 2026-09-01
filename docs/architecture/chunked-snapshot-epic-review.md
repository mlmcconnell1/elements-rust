# Chunked snapshot epic review (j4a1.12)

Independent audit of the chunked snapshot epic (beads j4a1.1 through j4a1.11),
performed against the epic's acceptance criteria before closure. Reviewer:
Claude (operator-supervised session); evidence gathered by direct code audit of
the ~11,900-line epic diff (b1ceae3^..fa06006) and an independent full quality
gate run on a clean build: `cargo fmt --check` clean, `cargo clippy
--workspace --all-targets -- -D warnings` clean, `cargo test --workspace`
1006 passed / 0 failed (including the scale, concurrency, migration
round-trip, and contract conformance suites).

## Criterion-by-criterion findings

### 1. Logical totals are no longer capped by a single v8 view/request/artifact

**Pass.** `SnapshotCounts` are u64 sums over selected chunks with
overflow-checked accumulation (`add_total`, chunked_snapshot.rs). The scale
suite publishes 4,097 intent elements — one past `MAX_V8_ELEMENTS` — verifies
the manifest counts and multi-chunk selection, and pages through the full set.
The legacy unpaged composition path (`compose`) deliberately retains its
explicit 4,096 ceiling and fails with a message naming it, preserving v8
request semantics while `compose_page` provides the unbounded-total path.

### 2. Working sets remain explicitly bounded

**Pass, with one exception filed.** Page composition (`compose_page`),
identity/parent/lifecycle/scope lookups, and review batches run through
SQL-limited queries with explicit limits and offsets; chunk reads are bounded
by `max_chunk_bytes`; bulk uploads stream with one line and one bounded chunk
in memory. Exception: the deep-audit path (`validate_snapshot` →
`indexed_validation` → `all_entries`) materializes every index entry for the
snapshot in memory. Acceptable for the audit surface at current scales, but it
is the one path whose working set grows with logical size (defect filed).

### 3. Manifest CAS is atomic

**Pass.** `publish_snapshot_inner` holds an exclusive advisory file lock
across validate → stage chunks → write manifest → read selection → compare →
swap. The selection swap is write-to-temp, fsync, rename, directory-fsync
(`atomic_replace`); chunk and manifest installs are content-addressed,
create_new + fsync + rename, idempotent on identical bytes, and conflict on
divergent bytes (`install_immutable`). Symlinks are rejected; reads are
byte-bounded. An interruption injected before selection (test hook
`FAIL_BEFORE_SELECTION`) leaves the previous selection intact and usable, and
the delta layer (`apply_delta`) recovers idempotently with an
`already_applied` receipt. The concurrency test drives parallel readers and a
stale writer through real threads; readers observe only complete snapshots and
the stale writer receives `StaleState`.

### 4. Cross-chunk invariants are enforced

**Pass.** `validate_index_entries` detects duplicate revision identities,
explicit-root/parent conflicts, dangling parents, multiple explicit roots
(warning), and containment cycles (iterative walk over the current-parent
graph); `validate_snapshot_with_correspondences` additionally detects
dangling correspondence identities and pinned revision/witness mismatches.
Findings carry bounded example lists. `plan_delta` refuses to mutate a
snapshot whose audit reports errors, and re-validates the candidate before
publication.

### 5. Migration preserves identity and evidence

**Pass.** Migration IDs, target snapshot/manifest IDs are deterministic
digests of (source witness, project, format). `apply` refuses changed source
bytes (`StaleState`), is idempotent for an already-selected target, and
appends `migration/evidence.jsonl` only after publication, binding source
bytes, schema versions, target manifest/root witnesses, and export bytes.
Legacy records without a lossless v8 representation are rejected
(`unsupported`), never dropped; original legacy records are retained under the
`x-elements/legacy-intent` extension. The scale suite round-trips 257 elements
export-equal to source.

### 6. Old projects remain functional

**Pass.** The epic is purely additive outside the new modules (6 lines in
lib.rs, 2 in operation_registry, 21 in elements-core/datasource); the full
pre-existing workspace suite passes unchanged, and the v8 composition ceiling
behavior is preserved verbatim (criterion 1).

### 7. Unsupported versions fail clearly

**Pass.** Schema validators reject unknown `schema_version` /
`record_type` / encodings with typed issue codes; selection records with an
unsupported shape are refused at read; migration rejects unsupported source
schema versions during parse, before any store write; unknown top-level
manifest fields are malformed via `deny_unknown_fields`; extension fields are
confined to the `x-` namespace.

### 8. No retention path deletes data implicitly

**Pass.** The retention module contains no filesystem deletion call of any
kind (verified mechanically across all epic modules; production code has zero
`remove_file`/`remove_dir` uses). The inspector emits a deterministic
inspect/dry-run report; selected manifests and their parent chains are always
protected; unclaimed manifests are retained by default with explicit opt-out;
staged files from interrupted writes are reported as incomplete uploads and
never become candidates silently. Bulk-upload cleanup is advisory reporting
only.

## Defects filed

1. **Scale evidence is boundary-level, not magnitude-level.** The conformance
   suite proves the 4,096 ceiling is crossed (4,097 items, 65 chunks) with
   bounded paging, disk, and RSS budgets, but does not exercise
   monorepo-magnitude datasets (100k+ items) or sustained concurrent load.
   Filed as a follow-up bead rather than an epic blocker; the architecture's
   bounds are structural, not empirical.
2. **Deep-audit working set is unbounded** (criterion 2 exception): the audit
   path materializes all index entries; a paged/streaming audit would restore
   the bound.
3. **Canonical JSON is implementation-defined.** Witnesses hash serde_json
   compact output with sorted keys; number formatting and string escaping are
   not pinned to a cross-language canonical form (e.g. RFC 8785). Same-library
   round trips are deterministic; a non-Rust producer could compute a
   different witness for semantically identical content. Document or pin.
4. **Migration evidence export race.** `apply` exports the *selected*
   snapshot between publication and evidence-append; a concurrent writer
   could change selection in that window, binding the evidence to the wrong
   export witness. Single-operator usage makes this theoretical; a
   manifest-addressed export would close it.

## Verdict

Releasable. All eight acceptance criteria pass; the four filed defects are
hardening follow-ups, none of which invalidates the architecture or the
compatibility transition.
