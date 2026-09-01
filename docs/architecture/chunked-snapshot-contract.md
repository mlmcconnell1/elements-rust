# Chunked snapshot manifest and content contracts

Status: reviewed schema specification for the chunked intent and observed
structure work. The schema defines wire contracts; the application implements
repository-local immutable chunk storage and manifest selection separately.
The manifest and chunk contracts are complemented by a read-only retention
inspection contract; inspection does not select, delete, or migrate an
authority. Migration and intent mutation remain outside this contract.

## Authority boundary

The contract has two dataset kinds:

| Dataset | Authority | Meaning |
| --- | --- | --- |
| `intent` | `declared_intent` | Authored, reviewed, imported, or otherwise explicitly retained intent records. |
| `structure` | `observed_structure` | Analyzer observations and structural facts from a source snapshot. |

The matching `authority` field is mandatory to prevent a reader from treating
observed structure as authored intent. A manifest can select only one dataset
kind. Correspondence, reconciliation, and promotion are higher-level contracts
and cannot be inferred from a manifest or chunk.

## Canonical encoding and witnesses

The manifest schema is `elements.snapshot-manifest/1.0`; the immutable payload
schema is `elements.content-chunk/1.0`. A content chunk uses
`json-array-utf8/1`: its witnessed bytes are produced by recursively sorting
each JSON object's keys into a Rust `BTreeMap`, then calling the locked
`serde_json::to_vec` compact serializer on the resulting value. Array order is
preserved. Each item has an explicit, non-empty `order_key` and an opaque JSON
`value`, allowing intent and structure records to keep their own schemas.

This is a serializer-defined wire encoding, not a semantic JSON
canonicalization. The current lockfile pins `serde_json` 1.0.150 and its
`zmij` 1.0.21 number formatter; implementations in other languages must
reproduce those exact emitted bytes. In particular, strings use the escaping
selected by that serializer, non-ASCII Unicode is emitted as UTF-8, decimal
and exponent spellings are retained as emitted, and negative zero remains
`-0.0`. A change to serializer behavior requires a separately versioned
encoding/domain and an explicit migration; readers must not silently
reinterpret old witnesses.

The chunk witness is:

```text
sha256(elements.content-chunk/content/1\0 || `serde_json::to_vec` bytes)
```

The manifest `root_witness` is:

```text
sha256(elements.snapshot-manifest/root/1\0 || `serde_json::to_vec` bytes)
```

Root material contains the manifest schema version, snapshot ID, project ID,
dataset kind, logical counts, and the ordered chunk references. It excludes the
manifest ID, producer metadata, compatibility metadata, extensions, and the
root field itself. This makes the root a witness of logical content selection,
not of operational annotations. `ChunkReference` repeats the chunk witness,
range, counts, and byte count so a reader can validate a manifest before
opening payloads.

Conformance vector (the input is parsed JSON; the second line is the exact
byte sequence emitted under the current lockfile):

```text
{"z":-0.0,"é":"\u0000\n\"\\","a":[1.0,1e-6,1e-7,1e20,1e21]}
{"a":[1.0,1e-6,1e-7,1e+20,1e+21],"z":-0.0,"é":"\u0000\n\"\\"}
```

For the one-item chunk bytes
`[{"order_key":"a","value":{"a":2,"b":1}}]`, the content witness is
`sha256:0a241a89d7ed7d7f1e179c42b609583dae3b0fc61a38e809026f47b2193cc66c`.
The schema unit tests also pin a complete root-material projection and its
`sha256:e93babb1677000e4775d77bbeca924ac85de6df4372eec8b2303a028b6876e85`
witness.

Structural publications use one `structure` manifest for both canonical
streams. Each `ChunkItem.value` is an envelope with `stream` (`scaffold` or
`semantic`), `export_ordinal`, and the original `record`. The envelope keeps
the two observation projections distinguishable while allowing them to share
chunk boundaries. `export_ordinal` is local to its stream and lets an exporter
reconstruct the existing deterministic JSONL byte order; `order_key` is the
stable index order used for chunk ranges. Structural publication records the
source, registry, scaffold, and semantic-observation witnesses in manifest
provenance and uses the preceding selected structural root as its CAS parent.

## Ordering and counts

Chunk ordinals start at zero and are consecutive. Within a chunk, item order
keys are strictly increasing. Across a manifest, each chunk's first key must be
after the previous chunk's last key. Empty chunks are not valid; an empty
logical dataset is represented by an empty chunk list and all-zero counts.

Manifest counts are logical totals, not response sizes. Item, relationship,
root, revision, and byte counts must equal the sums of the selected chunk
metadata. A chunk is immutable and content-addressed by its witness; the same
payload may be referenced by multiple manifests, but duplicate references in
one manifest are invalid.

`parent_snapshot` carries an exact predecessor snapshot ID and root witness.
It is a compare-and-set anchor for later mutation work; it does not imply that
the predecessor remains retained or that a reader should follow a mutable
pointer.

## Retention and reclamation safety

Retention inspection uses `elements.snapshot-retention/1.0`. Its explicit
states are `selected`, `retained_history`, `pinned`, `decision_evidence`,
`migration_evidence`, `active_reader`, `incomplete_upload`, and
`recovery_window`. A claim names either an exact manifest/root pair or exact
chunk witnesses. Claims for decisions, migration evidence, active readers,
and recovery windows are therefore not inferred from filenames, timestamps,
or Git state. Expiry markers are informational; the caller supplies whether a
window is still active so the report remains deterministic.

The inspector always protects selected manifests and follows their exact
parent snapshot/root chain. By default, every other immutable manifest is
also retained history. An operator may explicitly opt out of that safety
default to inspect unselected-manifest chunks as candidates. Shared chunks
remain protected when any selected, retained, pinned, evidenced, or actively
read manifest references them. Orphaned chunks are reported only with their
exact content witness; staged files from interrupted writes are reported as
incomplete uploads and are never treated as authoritative chunks.

The output is a deterministic inspect/dry-run report containing candidate and
protected chunk witnesses, byte counts, exact manifest/root/claim witnesses,
and reasons. There is intentionally no destructive apply operation in this
contract. Any future deletion must be a separately named command with an
independent confirmation and recovery safeguards.

## Quotas and the v8 transition

The default operational quotas are explicit in the manifest:

| Contract | Default | Scope after chunking |
| --- | ---: | --- |
| `MAX_V8_ELEMENTS` | 4096 | `max_chunk_items` and `max_roots_per_chunk`; no logical-total ceiling. |
| `MAX_V8_SOURCES` | 128 | Sources returned in one page. |
| `MAX_V8_CONFLICTS` | 512 | Conflicts returned in one page/review projection. |
| `MAX_V8_CANDIDATES` | 128 | Candidates returned for one page/result. |
| `MAX_V8_SCOPES` | 128 | Scope values in one page/request projection. |
| `MAX_V8_SELECTOR_VALUES` | 128 | Selector values in one request. |
| `MAX_V8_EXTENSIONS` | 128 | Extensions in one chunk/manifest projection. |
| `MAX_V8_INPUT_WITNESSES` | 128 | Input witnesses in one manifest. |

The new defaults also retain 8 MiB per chunk, 256 items and 1 MiB per page,
and 1024 items per review batch. These are working-set and response limits.
They do not cap the manifest's logical item, root, relationship, revision, or
chunk totals. Large datasets are read as bounded pages/chunks and are never
required to fit one request, session frame, or inline artifact.

## Provenance, compatibility, and extensions

Every manifest identifies its producer, producer version, creation time, and a
bounded map of exact input witnesses. Compatibility metadata names the reader
schema and sorted supported export/features lists. Unsupported versions must be
rejected by readers; this contract does not define a fallback interpretation.

Unknown top-level fields are malformed. Forward-compatible fields must be
placed in the explicit `extensions` object under lowercase `x-` names such as
`x-vendor.example/feature`. Extension values are opaque and do not contribute
to the root witness. Readers may ignore an extension only after accepting the
manifest schema and authority; they must not silently reinterpret a known field.

## Validation examples

The schema-layer tests cover:

* a valid intent chunk and manifest round trip with computed witnesses;
* object-member reordering (same chunk witness) versus item reordering
  (different witness);
* locked-`serde_json` conformance bytes for nested key ordering, Unicode,
  escaping, decimal numbers, exponent spelling, and negative zero;
* duplicate/non-increasing order keys, bad chunk boundaries, count and byte
  mismatches, and wrong content/root witnesses;
* non-consecutive or duplicate manifest chunks and mismatched intent versus
  observed-structure authority;
* zero quotas, invalid extension names, unsorted compatibility lists, and
  quota boundaries;
* a logical count larger than 4096 remaining representable while one chunk is
  still bounded.

These tests validate pure values and bytes only. The application-level store
tests cover durable publication, atomic manifest selection, retry, and
interruption behavior. The application-layer retention tests additionally
cover shared chunks, selected snapshots, explicit reader/pin/recovery claims,
interrupted staging, and false-positive resistance; reclamation remains
inspect-only. Persistence, atomic manifest selection, chunk reclamation,
migration, import/export commands, and request streaming belong to the
appropriate implementation beads.

## Bulk request artifacts

Large mutation or import inputs use the `elements.bulk-artifact-manifest/1.0`
contract rather than being embedded in one JSON request or session frame. The
wire encoding is `ndjson-utf8/1`: each chunk is a bounded sequence of
newline-terminated JSON values, with a bounded line size. Chunk bytes are
validated as they arrive and are addressed by
`sha256(elements.bulk-artifact/chunk/1\0 || chunk_bytes)`. The final artifact
witness is `sha256(elements.bulk-artifact/content/1\0 || concatenated_chunk_bytes)`.

An upload is bound to an opaque upload ID, artifact ID, and authorization scope
at creation. It is staged below an unselected `uploads/` directory, and each
validated chunk is installed immutably before upload state advances. Replaying
the same ordinal and bytes succeeds; a different replay or a gap is rejected.
Finalization requires an exact manifest whose chunk references, counts, limits,
scope, and witness match the staged upload. Only then is the immutable artifact
and manifest installed and a path-free `elements.bulk-artifact-handle/1.0`
returned.

The handle contains no filesystem reference. Readers receive an authorized
store instance from the repository/session owner and can open only the object
addressed by the handle after revalidating its manifest and digest. Incomplete
uploads are never selected and are not deleted automatically. The store only
reports age-qualified cleanup candidates for a separately explicit policy.
Existing inline request paths retain their operation-specific bounded-input
and session-frame limits; an artifact handle is the opt-in escape hatch for
bulk records, not a way to bypass those envelope limits.

## Scale and resource conformance

`crates/elements-app/tests/chunked_snapshot_scale.rs` is the reproducible
large-data witness for this contract. It creates all scratch data below the
repository `target/` directory and removes each case with `TempDir` cleanup;
it never uses the host temporary filesystem. The primary matrix uses 4,097
intent elements, 65 content chunks of at most 64 items, 1,024-item pages, and
a one-item delta that rewrites at most one chunk. The unpaged compositor must
reject this logical set because the 4,096 v8 view ceiling is an operation
bound, not a snapshot-total bound.

The same test matrix exercises concurrent complete-snapshot reads during
publication, stale manifest writers, a 257-line migration round trip,
multi-chunk NDJSON ingestion, and a 5,000-record structural snapshot. Its
budgets are 96 MiB for retained scale-case storage and 1 GiB peak process RSS;
the test emits the observed store size, peak RSS, chunk counts, affected
chunks, publication time, and initial/final root witnesses on stderr as
`elements.chunked-snapshot-scale/1.0`. Timing is evidence for the host rather
than a portable pass/fail threshold.

Run the bounded matrix with:

```bash
cargo test -p elements-app --test chunked_snapshot_scale -- --test-threads=1
```

The opt-in monorepo-magnitude witness uses 100,001 intent elements, 256-item
chunks, 4,096-item pages, and eight concurrent readers performing two full
pagination rounds each. It is ignored during normal test runs so CI remains
fast. Run the exact release-mode case with:

```bash
cargo test --release -p elements-app --test chunked_snapshot_scale \
  monorepo_magnitude_snapshot_pages_survive_sustained_concurrent_reads \
  -- --ignored --exact --test-threads=1 --nocapture
```

Its acceptance budgets are 256 MiB for the repository-local retained artifact
directory and 2 GiB for peak process RSS. The test asserts pagination
conservation, strict page ordering, complete immutable reads under sustained
concurrency, multiple chunks, and those resource ceilings; elapsed time is
reported as host evidence and is intentionally not a pass/fail condition.
